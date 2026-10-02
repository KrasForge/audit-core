"""Phase 10.6-10.8 — lower the audit's own findings into runtime monitors.

Four modules built this capability and then nothing called any of them:
:mod:`audit_core.monitor_dsl` (#2110) is the CEP pattern IR,
:mod:`audit_core.invariant_monitor` (#2115) lowers a p2 invariant to it,
:mod:`audit_core.exploit_monitor` (#2116) lowers a p6 exploit scenario to it,
and :mod:`audit_core.monitor_compile` (#2114) lowers the IR to a Forta,
Defender or Tenderly configuration. Verified before writing any of this: a grep
over ``src/`` found each of the four referenced only by its own file and its own
test. So Phase 10 derived its monitors from scratch in ``automated_monitoring``,
and the properties the audit actually proved -- the invariants it derived, the
exploits it demonstrated -- never became production monitors at all. This is the
orchestrator that gives them one. (#3367, #2114, #2115, #2116)

The three tools are a chain, not three tools:

    p2 invariants.json ─┐
                        ├─> monitor-patterns.json ─> compiled-monitors.json
    p6 exploit chains ──┘        (10.6 / 10.7)            (10.8)
                                                            │
                                          10B monitor_scaffold writes each
                                          config as a deployable file

Functional core / imperative shell: every ``build_*`` is pure (dicts in, value
object out) and only the ``run_*`` wrappers touch the filesystem.

**Nothing here degrades on a missing binary**, because there is no binary: the
lowering and the config generation are pure Python and always run. What DOES
degrade is deployment, which needs the backend's credentials, and that is
recorded per backend in ``deployability`` with a ``skippedReason`` -- the config
file is still written either way. The other degradation is an upstream that
produced nothing, recorded per origin so a skipped invariant lowering can never
hide a successful exploit lowering, or read as "this protocol needs no
monitors".
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.artifact_io import atomic_write_text
from audit_core.exploit_monitor import lower_scenario
from audit_core.invariant_monitor import lower_invariant
from audit_core.models import (
    BackendDeployability,
    CompiledMonitorConfig,
    CompiledMonitors,
    LoweringSource,
    MonitorPattern,
    MonitorPatterns,
    UnloweredSource,
)
from audit_core.monitor_compile import (
    BACKENDS,
    compile_pattern,
    credential_env,
    is_deployable,
)
from audit_core.monitor_dsl import EventPattern, event_pattern_from_dict, render
from audit_core.runner import log

#: The two upstream families that lower into ``monitor-patterns.json``. Each
#: producer owns exactly one and rewrites only its own rows.
ORIGIN_INVARIANT = "invariant"
ORIGIN_EXPLOIT = "exploit-scenario"

#: Origin -> the id prefix its patterns are numbered under. Separate id spaces
#: because the two producers run independently: numbering both ``MON-###`` off
#: one counter would renumber the invariant monitors every time the exploit
#: lowering re-ran, and the compiled artifact joins on this id.
_ID_PREFIX = {ORIGIN_INVARIANT: "MON-INV", ORIGIN_EXPLOIT: "MON-EXP"}

#: The p2 buckets ``invariants.json`` splits its entries across, in the order
#: ``automated_monitoring`` already reads them, so the two agree on numbering.
_INVARIANT_BUCKETS = ("accounting", "authorization", "lifecycle", "economic")

#: Severity labels a p6 artifact may carry that mean something to a backend.
#: Anything else falls back to the lowering module's own default rather than
#: being passed through, so a free-text severity cannot reach a Forta manifest.
_KNOWN_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})


def _log(phase: str, msg: str) -> None:
    log(phase, msg)


# ── shared: pattern records ────────────────────────────────────────────────


def _pattern_record(
    ep: EventPattern, *, origin: str, index: int, source_id: str,
) -> MonitorPattern:
    """One :class:`EventPattern` as its artifact row."""
    return MonitorPattern(
        id=f"{_ID_PREFIX[origin]}-{index:03d}",
        name=ep.name,
        origin=origin,
        sourceId=source_id,
        severity=ep.severity,
        description=ep.description,
        dsl=render(ep),
        events=list(ep.event_names()),
        body=ep.body.to_dict(),
        provenance=dict(ep.provenance),
    )


def _deduplicate_names(patterns: list[MonitorPattern]) -> None:
    """Make every pattern name unique, in place.

    Both lowerings name a pattern by slugifying its source text, so two
    invariants over the same variable, or two chains with the same title, land
    on the same name. The name becomes the Forta ``alertId`` and the Defender
    Sentinel name downstream, where a collision means two bots fighting over one
    alert stream -- which reads on the dashboard as one flapping monitor rather
    than two distinct ones.
    """
    seen: dict[str, int] = {}
    for p in patterns:
        base = p.name or "monitor"
        count = seen.get(base, 0)
        seen[base] = count + 1
        if count:
            p.name = f"{base}_{count + 1}"


def _existing_patterns(existing: dict | None, keep_origin: str) -> list[MonitorPattern]:
    """Rows from a prior ``monitor-patterns.json`` whose origin is *keep_origin*."""
    rows = (existing or {}).get("patterns")
    if not isinstance(rows, list):
        return []
    out: list[MonitorPattern] = []
    for row in rows:
        if not isinstance(row, dict) or row.get("origin") != keep_origin:
            continue
        out.append(MonitorPattern(
            id=str(row.get("id") or ""),
            name=str(row.get("name") or ""),
            origin=keep_origin,
            sourceId=str(row.get("sourceId") or ""),
            severity=str(row.get("severity") or ""),
            description=str(row.get("description") or ""),
            dsl=str(row.get("dsl") or ""),
            events=[str(e) for e in (row.get("events") or [])],
            body=dict(body) if isinstance(body := row.get("body"), dict) else {},
            provenance=(
                dict(row["provenance"])
                if isinstance(row.get("provenance"), dict) else {}
            ),
            jev=dict(row["jev"]) if isinstance(row.get("jev"), dict) else {},
        ))
    return out


def _existing_of(existing: dict | None, key: str, keep_origin: str) -> list[dict]:
    """``skipped`` / ``sources`` rows of the OTHER origin, carried through."""
    rows = (existing or {}).get(key)
    if not isinstance(rows, list):
        return []
    return [
        r for r in rows
        if isinstance(r, dict) and r.get("origin") == keep_origin
    ]


def _merge(
    *,
    origin: str,
    fresh_patterns: list[MonitorPattern],
    fresh_skipped: list[UnloweredSource],
    fresh_source: LoweringSource,
    existing: dict | None,
) -> MonitorPatterns:
    """Fold this origin's fresh result over the other origin's kept rows.

    The two producers share one artifact because they produce one kind of thing:
    a CEP pattern with provenance. Sharing it is what lets the compiler consume
    both with a single input, and it keeps ``invariantCoverage`` and the exploit
    monitors in one place a reader can compare. The cost is that each producer
    must preserve what it did not write, which is what this does.
    """
    other = ORIGIN_EXPLOIT if origin == ORIGIN_INVARIANT else ORIGIN_INVARIANT
    kept_patterns = _existing_patterns(existing, other)
    kept_skipped = _existing_of(existing, "skipped", other)
    kept_sources = _existing_of(existing, "sources", other)

    patterns = kept_patterns + fresh_patterns
    _deduplicate_names(patterns)
    skipped = [
        UnloweredSource(
            origin=str(r.get("origin") or ""),
            sourceId=str(r.get("sourceId") or ""),
            source=str(r.get("source") or ""),
            reason=str(r.get("reason") or ""),
            jev=dict(r["jev"]) if isinstance(r.get("jev"), dict) else {},
        )
        for r in kept_skipped
    ] + fresh_skipped
    sources = [
        LoweringSource(
            origin=str(r.get("origin") or ""),
            status=str(r.get("status") or ""),
            skippedReason=str(r.get("skippedReason") or ""),
            read=int(r.get("read") or 0),
            lowered=int(r.get("lowered") or 0),
            unlowered=int(r.get("unlowered") or 0),
        )
        for r in kept_sources
    ] + [fresh_source]
    sources.sort(key=lambda s: s.origin)

    ran = [s for s in sources if s.status == "run"]
    if ran:
        status, reason = "run", ""
    else:
        status = "skipped"
        reason = "; ".join(
            f"{s.origin}: {s.skippedReason}" for s in sources if s.skippedReason
        ) or "no upstream produced a monitorable property"
    return MonitorPatterns(
        status=status,
        skippedReason=reason,
        sources=sources,
        patterns=patterns,
        skipped=skipped,
        notes=(
            f"{len(patterns)} runtime monitor pattern(s) from "
            f"{len(sources)} source family/families, {len(skipped)} upstream "
            f"record(s) not lowerable"
        ),
    )


# ── 10.6  invariant → monitor ──────────────────────────────────────────────


def _invariant_entries(invariants: dict | None) -> list[tuple[str, dict]]:
    """``(bucket, entry)`` across the four p2 buckets, in bucket order."""
    payload = invariants or {}
    out: list[tuple[str, dict]] = []
    for bucket in _INVARIANT_BUCKETS:
        for entry in payload.get(bucket) or []:
            if isinstance(entry, dict):
                out.append((bucket, entry))
    return out


def build_invariant_monitors(
    invariants: dict | None,
    *,
    existing: dict | None = None,
    severity: str = "high",
) -> MonitorPatterns:
    """Lower every p2 invariant that carries an expression. Pure.

    Drives the per-invariant API (``lower_invariant``) rather than the module's
    ``lower_invariants`` roll-up: the roll-up folds the whole list into
    ``{monitors, skipped, summary}`` and drops which invariant each monitor came
    from, and reports a skip as ``repr(inv)`` -- the raw dict. The one thing a
    production monitor must carry is the id of the audited property it enforces,
    so the id has to survive, and a conjunction lowering to two monitors means
    position alone cannot recover it.
    """
    entries = _invariant_entries(invariants)
    patterns: list[MonitorPattern] = []
    unlowered: list[UnloweredSource] = []

    for idx, (bucket, entry) in enumerate(entries):
        inv_id = str(entry.get("id") or "") or f"INV-{idx + 1}"
        expression = str(entry.get("expression") or "").strip()
        if not expression:
            unlowered.append(UnloweredSource(
                origin=ORIGIN_INVARIANT, sourceId=inv_id,
                source=str(entry.get("description") or ""),
                reason=(
                    "the invariant carries no machine-checkable expression, "
                    "only prose. Write `expression` on the p2 entry to make it "
                    "monitorable"
                ),
            ))
            continue
        # `kind` and `source` travel into the monitor's provenance, so the
        # deployed check names the bucket and the derivation it came from.
        lowered = lower_invariant(
            {"expression": expression, "kind": entry.get("category") or bucket,
             "source": entry.get("source") or ""},
            severity=severity,
        )
        if not lowered:
            unlowered.append(UnloweredSource(
                origin=ORIGIN_INVARIANT, sourceId=inv_id, source=expression,
                reason=(
                    "the expression carries no comparison to check per block "
                    "(a disjunction, a quantifier or a call with no operator)"
                ),
            ))
            continue
        for ep in lowered:
            patterns.append(_pattern_record(
                ep, origin=ORIGIN_INVARIANT, index=len(patterns) + 1,
                source_id=inv_id,
            ))

    if not entries:
        source = LoweringSource(
            origin=ORIGIN_INVARIANT, status="skipped", skippedReason=(
                "invariants.json holds no invariant. Run spec-reconstruction "
                "first; a monitor is a p2 invariant checked at runtime"
            ),
        )
    else:
        source = LoweringSource(
            origin=ORIGIN_INVARIANT, status="run", read=len(entries),
            lowered=len(patterns), unlowered=len(unlowered),
        )
    return _merge(
        origin=ORIGIN_INVARIANT, fresh_patterns=patterns,
        fresh_skipped=unlowered, fresh_source=source, existing=existing,
    )


def run_invariant_monitors(
    invariants: dict | None = None,
    *,
    existing: dict | None = None,
    severity: str = "high",
    output_dir: Path | None = None,
) -> MonitorPatterns:
    """Lower the p2 invariants and write ``monitor-patterns.json``. The shell."""
    _log("10.6", "lowering p2 invariants to runtime monitor patterns")
    result = build_invariant_monitors(
        invariants, existing=existing, severity=severity,
    )
    _report(result, "10.6", ORIGIN_INVARIANT)
    _write(result.to_dict(), output_dir, "monitor-patterns.json")
    return result


# ── 10.7  exploit scenario → detection pattern ─────────────────────────────


def _severity_of(row: dict, default: str) -> str:
    label = str(row.get("combinedSeverity") or row.get("severity") or "").lower()
    return label if label in _KNOWN_SEVERITIES else default


def _exploit_scenarios(
    exploit_chains: dict | None, validated_findings: dict | None,
) -> list[tuple[str, dict]]:
    """``(source_id, scenario)`` for every p6 record that describes a sequence.

    Two shapes, deliberately adapted here rather than in ``exploit_monitor``: a
    chain already carries ``steps[].action``, while a validated finding carries
    ``callSequence`` (a list of call strings) under a key the lowering does not
    look for. Reshaping in the shell keeps the pure module free of this
    pipeline's field names.
    """
    out: list[tuple[str, dict]] = []
    for chain in (exploit_chains or {}).get("chains") or []:
        if not isinstance(chain, dict):
            continue
        cid = str(chain.get("id") or "") or f"CHAIN-{len(out) + 1}"
        out.append((cid, chain))
    for finding in (validated_findings or {}).get("findings") or []:
        if not isinstance(finding, dict):
            continue
        calls = [str(c) for c in (finding.get("callSequence") or []) if str(c)]
        fid = str(finding.get("id") or "") or f"FIND-{len(out) + 1}"
        out.append((fid, {
            "title": finding.get("title") or "",
            "steps": calls,
            "findingId": fid,
            "violatedProperty": finding.get("invariantViolated") or "",
            "source": "validated-findings",
            "severity": finding.get("severity") or "",
        }))
    return out


def build_exploit_monitors(
    exploit_chains: dict | None,
    validated_findings: dict | None,
    *,
    existing: dict | None = None,
    severity: str = "critical",
    judge=None,
) -> MonitorPatterns:
    """Lower every p6 exploit sequence to a correlated detection pattern. Pure.

    *judge* ``(source_id, step actions, guessed event names)`` may name each
    step's event from the contract's declared events and its correlation
    parameter (10.10, the typed model behind ``TYPESAFE_API_KEY``). The guess
    from the call name used to be the only answer, so a monitor watching
    ``Withdraw`` for a function that emits ``Withdrawn`` never fired. A step the
    judge located but found no declared event for is not lowered under the
    guess: the record goes to ``skipped``, flagged for the agent. (#3893)

    Same reason as the invariant side for driving ``lower_scenario`` per record
    instead of the ``lower_scenarios`` roll-up: the roll-up loses which chain or
    finding each monitor watches for, and a detection pattern that cannot cite
    the exploit it detects is a monitor nobody can triage an alert from.
    """
    scenarios = _exploit_scenarios(exploit_chains, validated_findings)
    patterns: list[MonitorPattern] = []
    unlowered: list[UnloweredSource] = []

    for source_id, scenario in scenarios:
        title = str(scenario.get("title") or "")
        judged = _judge_steps(judge, source_id, scenario)
        if judged is not None and judged["unknown"]:
            steps = ", ".join(str(i + 1) for i in judged["unknown"])
            unlowered.append(UnloweredSource(
                origin=ORIGIN_EXPLOIT, sourceId=source_id, source=title,
                reason=(
                    f"the typed model found no declared event for step(s) {steps}, "
                    f"so the monitor is not emitted under a guessed event name. "
                    f"Flagged for the agent to name the event"
                ),
                jev=judged["jev"],
            ))
            continue
        kwargs: dict = {}
        if judged is not None:
            kwargs["events"] = judged["events"]
            keys = {k for k in judged["keys"] if k}
            if len(keys) == 1 and all(judged["keys"]):
                kwargs["correlate_on"] = (keys.pop(),)
        ep = lower_scenario(
            scenario, severity=_severity_of(scenario, severity), **kwargs)
        if ep is None:
            unlowered.append(UnloweredSource(
                origin=ORIGIN_EXPLOIT, sourceId=source_id, source=title,
                reason=(
                    "the record names no call or action, so there is no event "
                    "sequence to watch for. Record the exploit's call sequence "
                    "to make it detectable"
                ),
            ))
            continue
        patterns.append(_pattern_record(
            ep, origin=ORIGIN_EXPLOIT, index=len(patterns) + 1,
            source_id=source_id,
        ))
        if judged is not None:
            patterns[-1].jev = judged["jev"]

    if not scenarios:
        source = LoweringSource(
            origin=ORIGIN_EXPLOIT, status="skipped", skippedReason=(
                "no exploit chain and no validated finding to lower. Run "
                "exploit-chains and exploit-validation first; a detection "
                "pattern is a demonstrated attack, watched for"
            ),
        )
    else:
        source = LoweringSource(
            origin=ORIGIN_EXPLOIT, status="run", read=len(scenarios),
            lowered=len(patterns), unlowered=len(unlowered),
        )
    return _merge(
        origin=ORIGIN_EXPLOIT, fresh_patterns=patterns,
        fresh_skipped=unlowered, fresh_source=source, existing=existing,
    )


def _judge_steps(judge, source_id: str, scenario: dict) -> dict | None:
    if judge is None:
        return None
    from audit_core.exploit_monitor import _event_name, _steps_of

    actions = [a for a, _ in _steps_of(scenario)]
    if not actions:
        return None
    return judge(source_id, actions, [_event_name(a) for a in actions])


def run_exploit_monitors(
    exploit_chains: dict | None = None,
    validated_findings: dict | None = None,
    *,
    existing: dict | None = None,
    severity: str = "critical",
    output_dir: Path | None = None,
    repo: Path | None = None,
    jev_output_dir: Path | None = None,
) -> MonitorPatterns:
    """Lower the p6 exploits and write ``monitor-patterns.json``. The shell.

    With ``TYPESAFE_API_KEY`` set and *repo* given, each step's event and
    correlation key are chosen from the contract's declared events (10.10,
    decisions under *jev_output_dir*). (#3893)
    """
    _log("10.7", "lowering p6 exploit scenarios to detection patterns")
    judge = None
    if repo is not None:
        from audit_core import jev

        if jev.enabled():
            from audit_core.phases.p10_monitoring import jev_p10

            judge = jev_p10.exploit_step_judge(
                repo, jev_p10.session(jev_output_dir or output_dir))
    result = build_exploit_monitors(
        exploit_chains, validated_findings, existing=existing, severity=severity,
        judge=judge,
    )
    _report(result, "10.7", ORIGIN_EXPLOIT)
    _write(result.to_dict(), output_dir, "monitor-patterns.json")
    return result


# ── 10.8  pattern → deployable backend configuration ───────────────────────


def parse_backends(raw: str | None) -> tuple[list[str], list[str]]:
    """``(known, unknown)`` from a comma-separated backend selector.

    An unknown backend is returned rather than raised on, so the tool compiles
    what it can and reports the rest instead of failing the whole phase over one
    typo.
    """
    if raw is None or not str(raw).strip():
        return list(BACKENDS), []
    known: list[str] = []
    unknown: list[str] = []
    for token in str(raw).split(","):
        name = token.strip().lower()
        if not name:
            continue
        if name in BACKENDS:
            if name not in known:
                known.append(name)
        elif name not in unknown:
            unknown.append(name)
    return known, unknown


def _deployability(backends: list[str]) -> list[BackendDeployability]:
    """Whether each backend can be deployed to from this environment.

    Generating a config never needs a credential, so this never gates the run.
    It records the ADR-001 shape one level down: the artifact is always written,
    and the *deploy* step is what no-ops, with the reason and the env var to set.
    """
    out: list[BackendDeployability] = []
    for backend in backends:
        env = credential_env(backend)
        configured = is_deployable(backend)
        out.append(BackendDeployability(
            backend=backend, credentialEnv=env, configured=configured,
            skippedReason="" if configured else (
                f"{env} is not set, so these configs cannot be deployed from "
                f"this environment. Each config file is still written, and "
                f"deploying it is an operator step"
            ),
        ))
    return out


def _backend_kwargs(
    backend: str, *, network: str, addresses: tuple[str, ...],
    chain_ids: tuple[int, ...],
) -> dict:
    """Per-backend options the compiler takes.

    ``monitor_compile.compile_all`` is bypassed for exactly this: it takes no
    options, so a Defender Sentinel would ship with an empty ``addresses`` list
    and a Forta manifest would claim chain 1 whatever the engagement targets.
    A config that names no contract is not the deployable watcher #2114 exists
    to produce.
    """
    if backend == "forta":
        return {"chain_ids": chain_ids}
    if backend == "defender":
        return {"network": network, "addresses": addresses}
    return {"network": str(chain_ids[0]) if chain_ids else "1"}


def build_compiled_monitors(
    patterns: dict | None,
    *,
    backends: str | None = None,
    scope: dict | None = None,
    report: dict | None = None,
) -> CompiledMonitors:
    """Compile every pattern to every selected backend. Pure."""
    # Deferred, and reaching into the sibling module's private helper on
    # purpose: `_sentinel_targets` is the single place that picks ONE chain and
    # collects only that chain's addresses, which is the #1744 fix for a
    # Sentinel config labelled with one network and carrying another's
    # addresses. A second copy here would be that bug, re-introduced. Deferred
    # because 10B imports this module for `scaffold_files`.
    from audit_core.phases.p10_monitoring.semi_automated_monitoring import (
        _sentinel_targets,
    )

    selected, unknown = parse_backends(backends)
    unlowered = [
        UnloweredSource(
            origin="backend", sourceId=name, source=name,
            reason=(
                f"unknown backend {name!r}. Known backends: "
                f"{', '.join(BACKENDS)}"
            ),
        )
        for name in unknown
    ]
    deployability = _deployability(selected)

    rows = (patterns or {}).get("patterns")
    rows = [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []
    if not rows or not selected:
        if not patterns:
            reason = (
                "monitor-patterns.json is absent. Run invariant-monitor and "
                "exploit-monitor first; there is no pattern to compile"
            )
        elif not selected:
            reason = (
                "no known backend was selected, so nothing could be compiled. "
                f"Known backends: {', '.join(BACKENDS)}"
            )
        else:
            reason = (
                "the lowering ran and produced no pattern, so there is nothing "
                "to compile. The reason each upstream record was not lowered is "
                "recorded in monitor-patterns.json"
            )
        return CompiledMonitors(
            status="skipped", skippedReason=reason, backends=selected,
            unlowered=unlowered, deployability=deployability,
            notes="no backend monitor configuration generated",
        )

    address_list, network = _sentinel_targets(scope or {}, report or {})
    addresses = tuple(address_list)
    chain_ids = _chain_ids(scope)

    compiled: list[CompiledMonitorConfig] = []
    for row in rows:
        pattern_id = str(row.get("id") or "")
        try:
            ep = event_pattern_from_dict(row)
        except ValueError as exc:
            # The pattern crossed the artifact boundary and did not survive it.
            # Reported, never dropped: a monitor that disappears between the
            # lowering and the compiler is one nobody knows is missing.
            unlowered.append(UnloweredSource(
                origin=str(row.get("origin") or ""), sourceId=pattern_id,
                source=str(row.get("dsl") or row.get("name") or ""),
                reason=f"the stored pattern could not be rebuilt: {exc}",
            ))
            continue
        for backend in selected:
            monitor = compile_pattern(ep, backend, **_backend_kwargs(
                backend, network=network, addresses=addresses,
                chain_ids=chain_ids,
            ))
            compiled.append(CompiledMonitorConfig(
                id=f"CMON-{len(compiled) + 1:03d}",
                patternId=pattern_id,
                backend=backend,
                name=monitor.name,
                origin=str(row.get("origin") or ""),
                severity=ep.severity,
                deployable=monitor.deployable,
                handler=monitor.handler,
                config=monitor.config,
                notes=list(monitor.notes),
                provenance=dict(ep.provenance),
            ))

    stateful = sum(1 for m in compiled if m.handler)
    return CompiledMonitors(
        status="run",
        backends=selected,
        patternsRead=len(rows),
        statefulHandlers=stateful,
        monitors=compiled,
        unlowered=unlowered,
        deployability=deployability,
        notes=(
            f"{len(compiled)} configuration(s) for {len(rows)} pattern(s) "
            f"across {len(selected)} backend(s); {stateful} need a stateful "
            f"handler"
        ),
    )


def _chain_ids(scope: dict | None) -> tuple[int, ...]:
    """Numeric chain ids from ``scope.chains[].chainId``, else mainnet."""
    ids: list[int] = []
    for chain in (scope or {}).get("chains") or []:
        if not isinstance(chain, dict):
            continue
        try:
            cid = int(chain.get("chainId") or 0)
        except (TypeError, ValueError):
            continue
        if cid and cid not in ids:
            ids.append(cid)
    return tuple(ids) or (1,)


def run_monitor_compile(
    patterns: dict | None = None,
    *,
    backends: str | None = None,
    scope: dict | None = None,
    report: dict | None = None,
    output_dir: Path | None = None,
) -> CompiledMonitors:
    """Compile the patterns and write ``compiled-monitors.json``. The shell."""
    _log("10.8", "compiling monitor patterns to backend configurations")
    result = build_compiled_monitors(
        patterns, backends=backends, scope=scope, report=report,
    )
    if result.status == "skipped":
        _log("10.8", f"skipped: {result.skippedReason}")
    else:
        undeployable = [d.backend for d in result.deployability if not d.configured]
        _log("10.8", (
            f"{len(result.monitors)} config(s) across "
            f"{len(result.backends)} backend(s)"
            + (f", not deployable from here: {', '.join(undeployable)}"
               if undeployable else "")
        ))
    _write(result.to_dict(), output_dir, "compiled-monitors.json")
    return result


# ── 10B consumer: the compiled configs as deployable scaffold files ────────


def scaffold_files(compiled: dict | None) -> list[tuple[str, str, str, str, str]]:
    """``(scaffold_id, backend, relative_path, content, compiled_id)`` per file.

    The 10B half of the chain: a compiled config is only a deployable watcher
    once it is a file on disk. Pure, so ``semi_automated_monitoring`` keeps the
    single redacting write choke point it already has.
    """
    if not isinstance(compiled, dict) or compiled.get("status") != "run":
        return []
    out: list[tuple[str, str, str, str, str]] = []
    for monitor in compiled.get("monitors") or []:
        if not isinstance(monitor, dict):
            continue
        cid = str(monitor.get("id") or "")
        backend = str(monitor.get("backend") or "")
        if not cid or not backend:
            continue
        stem = _ident(monitor.get("name") or cid)
        out.append((
            f"S-{cid}", backend, f"{backend}/derived_{stem}.json",
            json.dumps(monitor.get("config") or {}, indent=2), cid,
        ))
        handler = str(monitor.get("handler") or "")
        if handler:
            # A cross-event pattern is not expressible in any of the three
            # backends' declarative trigger, so the trigger config alone would
            # deploy a watcher that fires on each constituent event and never on
            # the pattern. The handler ships beside it for that reason.
            out.append((
                f"S-{cid}-handler", backend,
                f"{backend}/derived_{stem}.js", handler, cid,
            ))
    return out


def _ident(text: object) -> str:
    import re

    ident = re.sub(r"\W+", "_", str(text or "")).strip("_")
    return ident or "monitor"


# ── shell helpers ──────────────────────────────────────────────────────────


def _report(result: MonitorPatterns, phase: str, origin: str) -> None:
    mine = next((s for s in result.sources if s.origin == origin), None)
    if mine is None:
        return
    if mine.status == "skipped":
        _log(phase, f"skipped: {mine.skippedReason}")
    else:
        _log(phase, (
            f"{mine.lowered} pattern(s) from {mine.read} record(s), "
            f"{mine.unlowered} not lowerable"
        ))


def _write(data: dict, output_dir: Path | None, name: str) -> None:
    if output_dir is None:
        return
    output_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_text(output_dir / name, json.dumps(data, indent=2) + "\n")
