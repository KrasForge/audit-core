"""Phase 5 - Certora CVL specification scaffolding + prover run.

Fuzzing (see :mod:`invariant_harness`) and symbolic execution (see
:mod:`halmos_harness`) both drive the protocol's own bytecode. The Certora
Prover instead compiles each contract to its internal representation and
discharges CVL (Certora Verification Language) *rules* and *invariants* with an
SMT backend, proving a property over every reachable state or returning a
concrete counterexample call trace.

This module emits a ``<Contract>.spec`` CVL scaffold whose ``rule`` / ``invariant``
blocks are derived from the discovered invariants (``invariants_from_artefacts``
plus the p2 threat-model invariants), a matching ``certora.conf`` (files, verify
target, solc version taken from the p1 fingerprint when available), then wraps
``certoraRun`` with graceful degradation: the scaffold is always written, but the
prover only runs when both the ``certoraRun`` binary is on ``PATH`` *and* a
``CERTORAKEY`` is present in the environment. Rule results fold into
``provenProperties`` / ``violations`` of the p5 artefacts.
"""

from __future__ import annotations

import os
import re
import shutil
import time
from pathlib import Path

from audit_core.dyn_dedupe import dedupe_dynamic_results
from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    EntryPoint,
    Invariant,
    _augment_with_library,
    _contract_body,
    _ident,
    _primary_contract,
    extract_entry_points,
    invariants_from_artefacts,
)
from audit_core.runner import PROVER_ENV, run, save_raw

_SPEC_REL_DIR = "certora/specs"
_CONF_REL_DIR = "certora"
_SEMVER_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


# -- CVL spec generation -----------------------------------------------------


def _cvl_expression(expr: str) -> str:
    """Best-effort rewrite of a Solidity assertion into CVL surface syntax.

    Discovered invariant expressions are written against a Solidity harness
    handle (``target.totalAssets()``); in a CVL invariant the contract methods
    are referenced bare and the contract under verification is ``currentContract``.
    Stripping only the ``target.``/``t.`` handle left ``target`` undefined
    wherever it was not a member-access qualifier -- the router invariant
    ``address(target).balance == 0`` and an ``address(this)`` holder both
    survived, producing an ill-typed CVL invariant (#1138). We therefore, in
    order: map ``address(target|t|this).balance`` to CVL's native-balance idiom
    ``nativeBalances[currentContract]``; resolve the contract's own address
    ``address(target|t|this)`` to ``currentContract``; strip a leading
    ``target.``/``t.`` handle so getter calls land bare; and bind any residual
    bare ``target`` to ``currentContract``. Anything more exotic is left for the
    reviewer.
    """
    if not isinstance(expr, str):
        return ""
    s = re.sub(
        r"\baddress\(\s*(?:target|t|this)\s*\)\s*\.\s*balance\b",
        "nativeBalances[currentContract]", expr)
    s = re.sub(r"\baddress\(\s*(?:target|t|this)\s*\)", "currentContract", s)
    s = re.sub(r"\b(?:target|t)\.", "", s)
    s = re.sub(r"\btarget\b", "currentContract", s)
    return s.strip()


def _cvl_safe(fragment: object) -> str:
    """Neutralise a fragment before it is interpolated into the CVL spec.

    Invariant ids, descriptions, and expressions originate in threat-model /
    discovered-invariant artefacts, i.e. attacker-influenced text. A raw newline
    would break out of the ``//`` comment or the ``invariant ...;`` statement the
    fragment lands in, and a stray ``"`` could open an unterminated CVL string —
    either malforms the generated block (#1813). We collapse any newline /
    carriage-return run (with its surrounding whitespace) to a single space and
    escape double quotes before interpolation. Non-string input degrades to ``""``.
    """
    if not isinstance(fragment, str):
        return ""
    collapsed = re.sub(r"\s*[\r\n]+\s*", " ", fragment)
    return collapsed.replace('"', '\\"').strip()


def _spec_block(inv: Invariant, seen: set[str]) -> list[str]:
    """Render one invariant as a CVL ``invariant`` block or a ``rule`` stub."""
    ident = _ident(inv.id)
    base = ident
    n = 1
    while ident in seen:
        n += 1
        ident = f"{base}_{n}"
    seen.add(ident)

    desc = _cvl_safe(inv.description)
    expr = _cvl_safe(_cvl_expression(inv.expression))
    if expr:
        lines = []
        if desc:
            lines.append(f"// {desc}")
        lines.append(f"invariant {ident}()")
        lines.append(f"    {expr};")
        return lines
    # No machine-checkable expression yet: emit a rule stub the reviewer fills
    # in, keeping the spec structurally complete.
    return [
        f"rule {ident}() {{",
        f"    // TODO: encode invariant: {desc or _cvl_safe(inv.id)}",
        "    assert true;",
        "}",
    ]


def _cvl_return_clause(ep: EntryPoint) -> str:
    """Render a getter's ``returns (...)`` clause from its parsed ABI types.

    Falls back to ``uint256`` only when the source carried no explicit returns
    clause (so the declaration stays well-formed); an ``address``/``bool`` getter
    is now declared with its real type instead of the old hardcoded ``uint256``.
    """
    types = ep.return_types or ("uint256",)
    return f"returns ({', '.join(types)})"


#: A public state variable whose compiler-generated getter takes NO argument:
#: not a mapping, not an array. Those getters are exactly what a discovered or
#: seeded invariant calls, and they were never declared. (#2249, #2270)
_PUBLIC_VAR_RE = re.compile(
    r"^[ \t]*(?P<type>[A-Za-z_]\w*(?:\s*\.\s*\w+)?)\s+"
    r"(?:public)\s+(?:constant\s+|immutable\s+)?(?P<name>\w+)\s*(?:=|;)",
    re.MULTILINE,
)
#: Solidity value types whose CVL return type is the same token.
_CVL_VALUE_TYPES = re.compile(r"^(?:u?int\d*|address|bool|bytes\d+)$")


def _public_state_getters(source_text: str, contract: str) -> list[EntryPoint]:
    """Zero-arg getters generated for the target's public state variables. (#2249)

    ``_methods_block`` was built only from ``extract_entry_points``, which parses
    explicit ``function`` declarations — so ``uint256 public totalAssets;`` was
    never declared, and a CVL ``invariant`` body calling ``totalAssets()`` bare
    (env-less, which requires an ``envfree`` declaration) made the Prover reject
    the whole spec: the Certora lane then produced nothing at all.

    Only value-typed variables are emitted: a struct/mapping/array getter's CVL
    signature is not derivable from the declaration alone, and a wrong one is as
    fatal as a missing one.
    """
    if not source_text or not contract:
        return []
    body = _contract_body(source_text, contract)
    out: list[EntryPoint] = []
    seen: set[str] = set()
    for m in _PUBLIC_VAR_RE.finditer(body):
        sol_type = m.group("type").replace(" ", "")
        name = m.group("name")
        if name in seen or not _CVL_VALUE_TYPES.match(sol_type):
            continue
        seen.add(name)
        out.append(EntryPoint(
            name=name, param_types=(), mutability="view",
            return_types=(sol_type,)))
    return out


def _methods_block(entry_points: list[EntryPoint]) -> list[str]:
    """Declare view/pure getters so invariants can call them.

    Zero-arg *and* arg-taking getters are declared with their real return
    types. ``pure`` getters are provably env-independent and marked ``envfree``.
    ``view`` getters are marked ``envfree`` too (invariant expressions call them
    bare, which requires it) but flagged with a TODO since a view function may
    read ``block.*``/``msg.*``; drop ``envfree`` there if it does.
    """
    getters = [ep for ep in entry_points if ep.mutability in ("view", "pure")]
    if not getters:
        return []
    lines = ["methods {"]
    for ep in getters:
        params = ", ".join(ep.param_types)
        decl = (
            f"    function {ep.name}({params}) external "
            f"{_cvl_return_clause(ep)} envfree;"
        )
        notes = []
        if not ep.return_types:
            notes.append("confirm return type")
        if ep.mutability == "view":
            notes.append("drop envfree if it reads block/msg env")
        if notes:
            decl += "  // TODO: " + "; ".join(notes)
        lines.append(decl)
    lines.append("}")
    return lines


def generate_cvl_spec(
    invariants: list[Invariant],
    contract: str,
    entry_points: list[EntryPoint] | None = None,
    source_text: str = "",
) -> str:
    """Emit a ``<Contract>.spec`` CVL scaffold from the discovered invariants.

    Each invariant carrying an expression becomes a CVL ``invariant`` block; the
    rest become clearly-marked ``rule`` stubs with ``// TODO`` fill-ins. A
    ``methods`` block declares the contract's view/pure getters with their real
    ABI return types (``envfree`` so invariant expressions can call them
    directly), covering both zero-arg and arg-taking getters.
    """
    # Public state variables generate zero-arg getters that discovered and seeded
    # invariants overwhelmingly reference, but `extract_entry_points` only parses
    # explicit `function` declarations — so they were never declared `envfree`
    # and the Prover rejected the whole spec. (#2249)
    eps = list(entry_points or [])
    declared = {ep.name for ep in eps}
    eps += [
        g for g in _public_state_getters(source_text, contract)
        if g.name not in declared
    ]
    lines = [
        "// SPDX-License-Identifier: UNLICENSED",
        f"// Certora CVL specification for {contract}.",
        "// Generated by audit-core (p5). Fill in every // TODO before running",
        "// the prover: envfree signatures, rule bodies, and preserved blocks.",
    ]
    methods = _methods_block(eps)
    if methods:
        lines.append("")
        lines += methods

    seen: set[str] = set()
    for inv in invariants:
        lines.append("")
        lines += _spec_block(inv, seen)
    lines.append("")
    return "\n".join(lines) + "\n"


# -- certora.conf generation -------------------------------------------------


def _solc_binary(solc_version: str) -> str:
    """Map a semver like ``0.8.19`` to Certora's solc binary name ``solc8.19``.

    Certora selects the compiler by a ``solcMAJORMINOR`` (or ``solcMAJOR.MINOR.PATCH``)
    binary on PATH; the leading ``0.`` is dropped. A value that is already a
    binary name (or unparseable) is passed through unchanged.
    """
    m = _SEMVER_RE.search(solc_version)
    if not m:
        return solc_version
    major, minor, patch = m.group(1), m.group(2), m.group(3)
    if major == "0":
        return f"solc{minor}.{patch}"
    return f"solc{major}.{minor}.{patch}"


def _solc_from_fingerprint(fingerprint: dict | None) -> str:
    """Pull the first compiler version out of a fingerprint.json dict."""
    if not fingerprint:
        return ""
    compiler = fingerprint.get("compiler") or {}
    versions = compiler.get("versions") if isinstance(compiler, dict) else None
    if isinstance(versions, list) and versions:
        return str(versions[0])
    return ""


def generate_certora_conf(
    repo: Path,
    contract: str,
    solc_version: str = "",
    source_rel: str = "",
    spec_rel: str = "",
) -> dict:
    """Build a ``certora.conf`` dict (files, verify target, solc, msg).

    ``verify`` binds the contract to its generated spec; ``solc`` is derived from
    *solc_version* (a fingerprint compiler version) when supplied. Paths are kept
    relative to *repo* so ``certoraRun`` resolves them from the repo root — an
    absolute *source_rel*/*spec_rel* is re-expressed relative to *repo*, which
    the parameter previously only implied. (#2331)
    """
    def _rel(path: str) -> str:
        if not path:
            return path
        try:
            return str(Path(path).relative_to(Path(repo)))
        except ValueError:
            return path

    source_rel = _rel(source_rel)
    spec_rel = _rel(spec_rel)
    spec = spec_rel or f"{_SPEC_REL_DIR}/{contract}.spec"
    conf: dict = {
        "files": [source_rel] if source_rel else [],
        "verify": f"{contract}:{spec}",
        "msg": f"audit-core p5 Certora verification of {contract}",
        "rule_sanity": "basic",
    }
    solc = _solc_binary(solc_version)
    if solc:
        conf["solc"] = solc
    else:
        conf["solc"] = "solc"  # TODO: set the exact compiler binary
    return conf


# -- run integration ---------------------------------------------------------

_STATUS_PASS = ("SUCCESS", "SUCCEEDED", "PASSED", "VERIFIED", "PASS")
_STATUS_FAIL = ("VIOLATED", "FAILED", "FAIL")
#: "Not proven" is not "violated". ERROR/TIMEOUT/UNKNOWN mean the rule was never
#: decided — and `[ERROR]` also matches a *setup* failure line, so a
#: `[ERROR] Compilation failed: could not find solc8.19 on PATH` became a
#: high-severity formal-verification finding named `Compilation`. (#2250)
_STATUS_INCONCLUSIVE = ("ERROR", "TIMEOUT", "UNKNOWN")
_ALL_STATUSES = _STATUS_PASS + _STATUS_FAIL + _STATUS_INCONCLUSIVE
_STATUS_ALT = "|".join(_ALL_STATUSES)
# "name: STATUS" / "name = STATUS" (Certora verification summary lines).
_KV_RE = re.compile(
    rf"^\s*\"?(?P<name>[A-Za-z_]\w*)\"?\s*[:=]\s*\"?(?P<status>{_STATUS_ALT})\b",
    re.IGNORECASE,
)
# "[STATUS] name" / "rule name STATUS" style console lines.
_BRACKET_RE = re.compile(
    rf"\[(?P<status>{_STATUS_ALT})\]\s*(?P<name>[A-Za-z_]\w*)", re.IGNORECASE)
_RULE_RE = re.compile(
    rf"(?:rule|invariant)\s+(?P<name>[A-Za-z_]\w*)\b.*?"
    rf"(?P<status>{_STATUS_ALT})\b",
    re.IGNORECASE)


def parse_certora_output(
    text: str, known_rules: set[str] | frozenset[str] | None = None,
) -> dict:
    """Extract per-rule pass/fail/undecided from ``certoraRun`` output.

    Returns ``{"proven": [...names], "violations": [{"name", "counterexample"}],
    "inconclusive": [{"name", "verdict"}]}``. Several console shapes are
    tolerated (``name: SUCCESS``, ``[VIOLATED] name``, ``rule name VIOLATED``);
    the first status seen for a name wins.

    *known_rules*, when given, is the set of rule/invariant names the generated
    spec actually declares. ``_KV_RE`` matches ANY ``identifier: STATUS`` line
    anywhere in the console stream, so a JSON progress payload containing
    ``"status": "VERIFIED"`` produced ``proven: ["status"]`` — a fabricated proof
    that also satisfied the #1139 "recognised verdict" guard and let ``ok: true``
    through. Cross-checking against the spec's own rule names removes that whole
    class. (#2293)
    """
    proven: list[str] = []
    violations: list[dict] = []
    inconclusive: list[dict] = []
    seen: set[str] = set()
    for line in text.splitlines():
        m = _KV_RE.match(line) or _BRACKET_RE.search(line) or _RULE_RE.search(line)
        if not m:
            continue
        name = m.group("name")
        if name in seen:
            continue
        # Fail open on an empty set (nothing declared ⇒ nothing to cross-check
        # against); otherwise only a name the generated spec actually declares
        # may become a verdict. (#2293)
        if known_rules and name not in known_rules:
            continue
        status = m.group("status").upper()
        seen.add(name)
        if status in _STATUS_PASS:
            proven.append(name)
        elif status in _STATUS_INCONCLUSIVE:
            inconclusive.append({"name": name, "verdict": status.lower()})
        else:
            violations.append({"name": name, "counterexample": line.strip()})
    return {
        "proven": proven,
        "violations": violations,
        "inconclusive": inconclusive,
    }


def _verdict_status(verdict: object) -> str:
    """Extract an uppercase status token from a JSON rule verdict.

    Certora's machine-readable ``output.json`` records each rule's verdict either
    as a bare status string (``"VIOLATED"``) or as an object carrying a
    ``result``/``status``/``verdict`` field. Returns ``""`` when no status can be
    read, which the caller treats as *not* clean.
    """
    if isinstance(verdict, str):
        return verdict.strip().upper()
    if isinstance(verdict, dict):
        for key in ("result", "status", "verdict"):
            val = verdict.get(key)
            if isinstance(val, str):
                return val.strip().upper()
    return ""


def _parse_certora_report_json(report: dict) -> dict | None:
    """Parse Certora's machine-readable results report into proven/violations.

    Reads the ``rules`` map (``name -> verdict``) from ``output.json``. Only a
    verdict that is explicitly a PASS status counts as proven; every other
    verdict — VIOLATED, ERROR, TIMEOUT, or anything unrecognised — is recorded
    as a violation, so a VIOLATED rule can never be misread as clean (#1139).
    Returns ``None`` when *report* doesn't look like a Certora results report so
    the caller can fall back to console parsing.
    """
    rules = report.get("rules")
    if not isinstance(rules, dict):
        return None
    proven: list[str] = []
    violations: list[dict] = []
    inconclusive: list[dict] = []
    for name, verdict in rules.items():
        status = _verdict_status(verdict)
        if status in _STATUS_PASS:
            proven.append(str(name))
        elif status in _STATUS_INCONCLUSIVE or not status:
            # ERROR / TIMEOUT / an unrecognised verdict means the rule was never
            # *decided*. Calling it a violation manufactured a high-severity
            # formal finding out of a setup failure. (#2250)
            inconclusive.append(
                {"name": str(name), "verdict": (status or "unknown").lower()})
        else:
            violations.append(
                {"name": str(name), "counterexample": f"{name}: {status}"})
    return {
        "proven": proven, "violations": violations, "inconclusive": inconclusive}


# Clock / mtime-granularity slack when scoping reports to the current run start.
_REPORT_MTIME_SLACK = 2.0


def _find_certora_report(repo: Path, min_mtime: float | None = None) -> Path | None:
    """Locate the machine-readable Certora results JSON written by *this* run.

    ``certoraRun`` writes reports under ``.certora_internal/**/Reports/`` (the
    per-rule verdicts land in ``output.json``) and accumulates a timestamped
    subtree per invocation. So a run that fails before emitting a report (a
    compile/setup error, or a run targeting a different contract) leaves the
    newest *surviving* ``output.json`` belonging to a **previous** run; naively
    taking the newest-by-mtime match would fold that earlier run's — possibly a
    different contract's — verdicts into the current artifacts (#1813).

    When *min_mtime* (the current run's start time) is supplied we therefore
    ignore any report older than it, minus a small slack for clock / mtime
    granularity. The most recently modified remaining match wins. Returns
    ``None`` when no in-window report is present. With *min_mtime* left ``None``
    the historical newest-wins behaviour is preserved.
    """
    internal = repo / ".certora_internal"
    if not internal.is_dir():
        return None
    cutoff = None if min_mtime is None else min_mtime - _REPORT_MTIME_SLACK
    reports: list[tuple[float, Path]] = []
    for p in internal.glob("**/output.json"):
        if not p.is_file():
            continue
        try:
            mtime = p.stat().st_mtime
        except OSError:
            continue
        if cutoff is not None and mtime < cutoff:
            continue
        reports.append((mtime, p))
    if not reports:
        return None
    return max(reports, key=lambda r: r[0])[1]


def parse_certora_results(
    repo: Path,
    text: str,
    min_mtime: float | None = None,
    known_rules: set[str] | frozenset[str] | None = None,
) -> dict:
    """Parse rule results, preferring Certora's JSON report over console text.

    The console log is only a progress stream plus a report URL and may name no
    verdicts at all, so a genuinely VIOLATED run could otherwise read as clean
    (#1139). When ``.certora_internal`` holds a machine-readable ``output.json``
    it is authoritative; otherwise we fall back to tolerant console parsing.

    *min_mtime* (the current run's start time, when known) scopes the report
    search to this run so a **stale** ``output.json`` left by a previous
    invocation is never mis-attributed to the current one (#1813); left ``None``
    the newest report on disk is used.
    """
    import json

    report_path = _find_certora_report(Path(repo), min_mtime)
    if report_path is not None:
        try:
            report = json.loads(report_path.read_text())
        except (OSError, ValueError):
            report = None
        if isinstance(report, dict):
            parsed = _parse_certora_report_json(report)
            if parsed is not None:
                return parsed
    return parse_certora_output(text, known_rules)


def _to_violations(violations: list[dict]) -> list[dict]:
    return [
        {
            "property": v["name"],
            "method": "formal",
            "tool": "certora",
            "counterexample": v.get("counterexample", ""),
            "severity": "high",
            "findingId": "",
        }
        for v in violations
    ]


def _to_proven(proven: list[str]) -> list[dict]:
    return [
        {"property": name, "tool": "certora", "scope": "formal"}
        for name in proven
    ]


def _to_test_runs(parsed: dict, contract: str) -> list[dict]:
    runs: list[dict] = []
    for name in parsed["proven"]:
        runs.append({
            "method": "formal", "tool": "certora", "target": contract,
            "property": name, "result": "pass", "counterexample": "",
            "duration": "", "coverage": "", "notes": "",
        })
    for v in parsed["violations"]:
        runs.append({
            "method": "formal", "tool": "certora", "target": contract,
            "property": v["name"], "result": "fail",
            "counterexample": v.get("counterexample", ""),
            "duration": "", "coverage": "", "notes": "",
        })
    # An undecided rule is recorded so it is not silently absent, but with
    # `result: inconclusive`, which the p5 consumers exclude from the
    # tested/verified sets. It is neither a proof nor a violation. (#2250)
    for u in parsed.get("inconclusive") or []:
        runs.append({
            "method": "formal", "tool": "certora", "target": contract,
            "property": u["name"], "result": "inconclusive", "counterexample": "",
            "duration": "", "coverage": "",
            "notes": f"certora reported {u['verdict']}: rule not decided",
        })
    return runs


def _select_target(
    sources: list[tuple[str, str]], target_name: str | None,
) -> tuple[str, str, list[EntryPoint]] | None:
    """Pick the source with the most state-changing entry points (or a named one).

    Extraction is scoped to the file's resolved target contract. Unscoped, a
    function declared only on a sibling ``interface`` or helper contract in the
    same file was attributed to the target, inflating the state-changing count
    (so the "busiest target" slot could go to the wrong file) and feeding
    downstream generators methods the target does not expose. (#2269)
    """
    best: tuple[str, str, list[EntryPoint]] | None = None
    best_count = -1
    for path, text in sources:
        contract = _primary_contract(text, Path(path).stem)
        if target_name and contract != target_name:
            continue
        eps = extract_entry_points(text, contract)
        state_changing = sum(
            1 for e in eps if e.mutability not in ("view", "pure"))
        if state_changing > best_count:
            best_count, best = state_changing, (path, text, eps)
    if best is None or best_count <= 0:
        return None
    return best


def write_certora_scaffold(
    repo: Path,
    contract: str,
    source_rel: str,
    entry_points: list[EntryPoint],
    invariants: list[Invariant],
    solc_version: str = "",
    source_text: str = "",
) -> dict:
    """Write ``<Contract>.spec`` and ``<Contract>.conf`` under ``certora/``.

    Returns a manifest recording the target, asserted invariants, the generated
    file paths (relative to *repo*), and the conf dict.
    """
    import json

    repo = Path(repo)
    spec_rel = f"{_SPEC_REL_DIR}/{contract}.spec"
    conf_rel = f"{_CONF_REL_DIR}/{contract}.conf"
    (repo / _SPEC_REL_DIR).mkdir(parents=True, exist_ok=True)
    (repo / _CONF_REL_DIR).mkdir(parents=True, exist_ok=True)
    (repo / spec_rel).write_text(
        generate_cvl_spec(invariants, contract, entry_points, source_text))
    conf = generate_certora_conf(
        repo, contract, solc_version, source_rel=source_rel, spec_rel=spec_rel)
    (repo / conf_rel).write_text(json.dumps(conf, indent=2) + "\n")
    return {
        "contract": contract,
        "invariants": [inv.id for inv in invariants],
        "generatedFiles": [spec_rel, conf_rel],
        "specPath": spec_rel,
        "confPath": conf_rel,
        "conf": conf,
        "status": "generated",
    }


def run_certora(
    repo: Path,
    *,
    invariants: list[Invariant] | None = None,
    invariants_data: dict | None = None,
    fingerprint: dict | None = None,
    target_name: str | None = None,
    seed_library: bool = True,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    timeout: int = 1800,
) -> dict:
    """Generate the CVL spec + conf and run the Certora Prover over them.

    Picks the busiest in-scope contract, writes ``<Contract>.spec`` and
    ``<Contract>.conf`` under ``certora/`` from the supplied invariants (seeded
    with protocol-type library invariants when *seed_library* is set), then runs
    ``certoraRun`` and folds violated rules into ``violations`` and proven rules
    into ``provenProperties``. The scaffold is always written; the run degrades
    gracefully (``available: false``) when *skip_tools* is set, the ``certoraRun``
    binary is absent, or no ``CERTORAKEY`` is present in the environment.
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    repo = Path(repo)
    result: dict = {
        "tool": "certora", "available": False, "ran": False, "ok": False,
        "skippedReason": "", "contract": "", "generatedFiles": [],
        "violations": [], "provenProperties": [], "inconclusiveProperties": [],
        "testRuns": [],
    }

    selected = _select_target(gather_sources(repo), target_name)
    if selected is None:
        result["skippedReason"] = "no suitable target contract found"
        return result

    path, text, eps = selected
    contract = _primary_contract(text, Path(path).stem)
    invs = list(invariants) if invariants is not None else invariants_from_artefacts(
        invariants_data or {})
    if seed_library:
        invs = _augment_with_library(invs, text)

    solc_version = _solc_from_fingerprint(fingerprint)
    manifest = write_certora_scaffold(
        repo, contract, path, eps, invs, solc_version, source_text=text)
    result["contract"] = contract
    result["generatedFiles"] = manifest["generatedFiles"]
    result["specPath"] = manifest["specPath"]
    result["confPath"] = manifest["confPath"]

    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
        return result
    if shutil.which("certoraRun") is None:
        result["skippedReason"] = "certoraRun not found on PATH"
        return result
    if not os.environ.get("CERTORAKEY"):
        result["skippedReason"] = "CERTORAKEY not set in environment"
        return result

    result["available"] = True
    # Record run start so a stale .certora_internal report left by a previous
    # invocation isn't mis-attributed to this run (#1813).
    run_start = time.time()
    # The gate above proves CERTORAKEY is in *our* environment; without
    # declaring it the child never saw it, so the precondition passed and the
    # prover then failed to authenticate — a "ran and proved nothing" that is
    # indistinguishable from a genuine inconclusive result. (#3333)
    proc = run(
        ["certoraRun", manifest["confPath"]],
        cwd=repo,
        timeout=timeout,
        env_passthrough=PROVER_ENV,
    )
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    # certoraRun's console output carries the report URL and the rule verdicts;
    # `output_dir` existed purely for interface parity, so the only copy was
    # discarded after parsing and the "inspect the Certora report" instruction
    # below could not be followed. Persist it under `raw/`. (#2340)
    save_raw(output_dir, "certora", out)
    # Only the rule names the generated spec declares may become verdicts: the
    # console parser otherwise matched any `identifier: STATUS` line and invented
    # proven properties from JSON progress payloads. (#2293)
    known_rules = {_ident(inv.id) for inv in invs} | {inv.id for inv in invs}
    parsed = parse_certora_results(
        repo, out, min_mtime=run_start, known_rules=known_rules)
    result["ran"] = True
    result["violations"] = _to_violations(parsed["violations"])
    result["provenProperties"] = _to_proven(parsed["proven"])
    result["inconclusiveProperties"] = [
        {"property": u["name"], "tool": "certora", "verdict": u["verdict"]}
        for u in parsed.get("inconclusive") or []
    ]
    result["testRuns"] = _to_test_runs(parsed, contract)
    recognised = bool(
        parsed["proven"] or parsed["violations"] or parsed.get("inconclusive"))
    # A returncode of 0 with no recognised verdicts is NOT a clean result:
    # certoraRun's console output is a progress log + report URL that may name
    # no rules, which would otherwise let a genuinely VIOLATED run read as clean
    # (#1139). Require at least one recognised verdict and no violations.
    # An undecided rule is not a clean result either. (#2250)
    result["ok"] = (
        proc.returncode == 0
        and not parsed["violations"]
        and not parsed.get("inconclusive")
        and bool(parsed["proven"])
    )
    if proc.returncode == 0 and not recognised:
        result["skippedReason"] = (
            "certoraRun exited 0 but emitted no parseable rule verdicts; "
            "not treating as clean (inspect the Certora report"
            + (f"; console output saved under {output_dir / 'raw' / 'certora.txt'}"
               if output_dir else "")
            + ")")
    return result


# -- folding -----------------------------------------------------------------


def fold_into_test_results(existing: dict | None, result: dict) -> dict:
    """Append a Certora run's testRuns, violations and provenProperties."""
    from audit_core.models import DynamicAnalysisResults

    data = dict(existing) if existing else DynamicAnalysisResults().to_dict()
    runs = list(data.get("testRuns") or [])
    runs.extend(result.get("testRuns") or [])
    data["testRuns"] = runs
    viols = list(data.get("violations") or [])
    viols.extend(result.get("violations") or [])
    data["violations"] = viols
    proven = list(data.get("provenProperties") or [])
    proven.extend(result.get("provenProperties") or [])
    data["provenProperties"] = proven
    # Idempotent: folding the same run twice (halmos_check then
    # formal_verify, or a re-run while tuning) must not duplicate a
    # violation or a proven property. (#2254, #2295)
    return dedupe_dynamic_results(data)
