"""Phase 5.11 — dynamic gas & DoS testing.

Where the mutation pass (5.10) measures whether the suite would *catch* a bug,
this pass measures **gas-based liveness**: functions whose gas cost scales with
caller-controllable input can be pushed past the block gas limit, bricking a
shared flow (griefing / denial of service). The classic shapes are unbounded
loops over a user-growable collection, an external call *inside* a loop
(push-payment DoS), per-iteration storage writes, and an uncapped array that any
caller can grow.

Offline-first: a light structural scan always emits the **hotspot plan** — the
sites whose gas scales with `n`, classified by growth class and ranked — so an
auditor sees the DoS surface with no tool installed. It also scaffolds a Foundry
**gas-scaling harness** (call each hotspot with increasing input sizes, record
the gas curve). When Foundry is present and a `gas-curves.json` interchange file
is produced, the measured curves fold in and the projected DoS threshold (the
input size at which gas crosses a fraction of the block limit) is reported.

Doc 5.11 §11.2 makes gas *regression* the headline test-type: snapshot current
per-function gas and diff it against a committed baseline, flagging unexplained
increases. When a `gas-snapshot.json` (current) and a committed baseline
(`.gas-snapshot` at the repo root, or a `gas-baseline.json` override) are both
present, the per-function delta is computed and any growth beyond a tolerance is
surfaced as a regression. With no baseline the first run simply records the
current figures — no false regression.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core import runner
from audit_core.exploit_chaining import severity_rank
from audit_core.models import (
    DynamicAnalysisResults,
    GasCurvePoint,
    GasDosResults,
    GasHotspot,
    GasRegressionEntry,
    GasRegressionReport,
    GasScalingResult,
)
from audit_core.phase_inputs import phase_output_dir

PHASE = "gas-dos-test"

_DEFAULT_BLOCK_GAS_LIMIT = 30_000_000
_DEFAULT_MAX_HOTSPOTS = 200
# Allowed % gas increase before a delta is a regression. The doc's CI gate uses
# `forge snapshot --check --tolerance 1` (1% wiggle for compiler nondeterminism).
_DEFAULT_GAS_TOLERANCE_PCT = 1.0

# A Foundry `.gas-snapshot` line: `Contract:test_foo() (gas: 12345)`.
_SNAPSHOT_LINE_RE = re.compile(r"^(.*?)\s*\(gas:\s*(\d+)\)\s*$")

_LOOP_RE = re.compile(r"\b(for|while)\s*\(")
_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
# External / value-moving calls (push-payment DoS when inside a loop).
_EXTERNAL_CALL = re.compile(
    r"\.call\s*[\({]|\.delegatecall\s*\(|\.staticcall\s*\(|\.transfer\s*\(|"
    r"\.send\s*\(|\bI[A-Z]\w*\([^;]*\)\.\w+\s*\("
)
# A storage-ish write inside a loop: indexed assignment, .push, or delete.
_STORAGE_WRITE = re.compile(r"\w+\[[^\]]*\]\s*=(?!=)|\.push\s*\(|\bdelete\s+\w")
_PUSH = re.compile(r"(\w+)\.push\s*\(")
# An explicit numeric *upper* bound (`i < 100`, `i <= 8`) caps the iteration
# count. `<`/`<=` only — `> 0` is a decreasing loop's lower bound, not a cap.
_NUMERIC_CAP = re.compile(r"<=?\s*\d+\b")
_STATE_ARRAY = re.compile(
    r"^\s*[\w.\[\]]+\[\]\s+(?:public|private|internal)?\s*\w+\s*;", re.MULTILINE
)
_PUBLIC_FN = re.compile(r"\bfunction\s+\w+\s*\([^)]*\)[^{;]*\b(public|external)\b")
# A dynamic-array parameter (`address[] calldata users`, `uint256[] memory ids`).
# Fixed-size arrays (`uint256[8]`) are excluded — their `.length` is constant.
_ARRAY_PARAM_RE = re.compile(r"[\w.]+\[\]\s*(?:calldata|memory|storage)?\s*(\w+)")


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _in_scope_sol_files(repo: Path, scope: dict | None) -> list[str]:
    scope = scope or {}
    in_scope: list[str] = scope.get("inScope", []) or []
    out_scope: list[str] = scope.get("outOfScope", []) or []
    files: list[str] = []
    for p in repo.rglob("*.sol"):
        rel = str(p.relative_to(repo))
        if any(seg in rel for seg in ("test/", "tests/", "lib/", "node_modules/", "mock")):
            continue
        if out_scope and any(o in rel for o in out_scope):
            continue
        if in_scope and not any(s in rel for s in in_scope):
            continue
        files.append(rel)
    return sorted(files)


def _brace_body(text: str, from_index: int) -> tuple[str, int, int] | None:
    """From *from_index*, find the first ``{`` and return (body, open, close)
    where body is the text between the matching braces."""
    open_idx = text.find("{", from_index)
    if open_idx == -1:
        return None
    depth = 0
    for i in range(open_idx, len(text)):
        c = text[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:i], open_idx, i
    return text[open_idx + 1:], open_idx, len(text)


def _enclosing_function(text: str, index: int) -> str:
    last = ""
    for m in _FUNC_RE.finditer(text, 0, index):
        last = m.group(1)
    return last


def _enclosing_array_params(text: str, index: int) -> set[str]:
    """Names of the dynamic-array parameters of the function enclosing *index*.

    Any caller can pass an arbitrarily large calldata/memory array, so a loop
    bounded by such an array's ``.length`` is a caller-controlled bound (the
    classic batch-array griefing DoS)."""
    last = None
    for m in _FUNC_RE.finditer(text, 0, index):
        last = m
    if last is None:
        return set()
    paren = text.find("(", last.start())
    if paren == -1:
        return set()
    params = _paren_content(text, paren)
    return {pm.group(1) for pm in _ARRAY_PARAM_RE.finditer(params)}


def _paren_content(text: str, open_paren: int) -> str:
    depth = 0
    for i in range(open_paren, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren + 1:i]
    return text[open_paren + 1:]


def _matching_paren(text: str, open_paren: int) -> int:
    """Index of the ``)`` matching the ``(`` at *open_paren* (or ``len(text)``)."""
    depth = 0
    for i in range(open_paren, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    return len(text)


def _loop_body(text: str, after_paren: int) -> tuple[str, int, int] | None:
    """Return ``(body, body_start, body_end)`` for the loop whose condition's
    closing ``)`` is at *after_paren*.

    A braced body (``for (...) { ... }``) is delimited by matching braces. A
    braceless single-statement body (``for (...) doThing();``) runs to the next
    ``;`` — grabbing the next ``{`` (an unrelated later block) would miss the
    real body and misclassify the loop. Returns ``None`` when no body follows."""
    j = after_paren + 1
    while j < len(text) and text[j].isspace():
        j += 1
    if j >= len(text):
        return None
    if text[j] == "{":
        return _brace_body(text, j)
    semi = text.find(";", j)
    if semi == -1:
        return text[j:], j, len(text)
    return text[j:semi + 1], j, semi + 1


def _growth_class(condition: str, growable: set[str]) -> str:
    # An explicit numeric upper bound (`i < arr.length && i < 100`) caps the
    # iteration count regardless of any `.length` term — it never scales with
    # caller input, so classify it constant before the `.length` heuristic.
    if _NUMERIC_CAP.search(condition):
        return "O(1)"
    if ".length" in condition:
        base = re.search(r"(\w+)\.length", condition)
        if base and base.group(1) in growable:
            return "O(n)-user"
        return "O(n)-bounded"
    # A bare numeric bound (`i < 8`) is constant; anything else scales with input.
    if re.search(r"[<>]=?\s*\d+\b", condition):
        return "O(1)"
    return "O(n)-bounded"


def _array_length_capped(text: str, arr: str) -> bool:
    """True when a ``require(... <arr>.length ...)`` caps *arr* specifically.

    Scoped per-array so a length cap on one array doesn't mask an uncapped
    sibling in the same file."""
    return bool(
        re.search(rf"require\s*\([^;]*\b{re.escape(arr)}\.length", text)
    )


def _scan_file(rel: str, text: str) -> list[GasHotspot]:
    hotspots: list[GasHotspot] = []
    # State arrays that a caller can grow (a public/external fn pushes to them).
    growable: set[str] = set()
    has_public = bool(_PUBLIC_FN.search(text))
    state_arrays = {
        m.group(0).strip().rstrip(";").split()[-1]
        for m in _STATE_ARRAY.finditer(text)
    }
    for pm in _PUSH.finditer(text):
        if pm.group(1) in state_arrays and has_public:
            growable.add(pm.group(1))

    # Loop-based hotspots.
    for lm in _LOOP_RE.finditer(text):
        paren = text.find("(", lm.start())
        if paren == -1:
            continue
        close_paren = _matching_paren(text, paren)
        condition = text[paren + 1:close_paren]
        # Body starts *after* the condition's `)`, so a braceless loop body is
        # bounded by the next `;`, not the next `{` (which may be a later block).
        body_info = _loop_body(text, close_paren)
        if body_info is None:
            continue
        body, open_idx, _close = body_info
        line = _line_of(text, lm.start())
        fn = _enclosing_function(text, lm.start())
        # A caller-supplied array param is user-growable for *this* loop: any
        # caller can pass a huge array and push an unbounded loop past the gas
        # limit (classic batch-array DoS).
        loop_growable = growable | _enclosing_array_params(text, lm.start())
        growth = _growth_class(condition, loop_growable)
        header_snip = text[lm.start():open_idx].strip()[:160]

        if _EXTERNAL_CALL.search(body):
            hotspots.append(GasHotspot(
                file=rel, line=line, kind="external-call-in-loop",
                growthClass=growth, function=fn, snippet=header_snip,
                severity="high",
                rationale=(
                    "external call inside a loop: one reverting/expensive "
                    "callee, or a large collection, bricks the whole batch "
                    "(push-payment DoS)"
                ),
            ))
        elif _STORAGE_WRITE.search(body):
            hotspots.append(GasHotspot(
                file=rel, line=line, kind="storage-write-in-loop",
                growthClass=growth, function=fn, snippet=header_snip,
                severity="medium" if growth != "O(1)" else "low",
                rationale="storage write per iteration; gas scales with the loop bound",
            ))
        elif growth == "O(n)-user":
            hotspots.append(GasHotspot(
                file=rel, line=line, kind="unbounded-loop",
                growthClass=growth, function=fn, snippet=header_snip,
                severity="medium",
                rationale="loop bound is a caller-growable collection; gas is unbounded",
            ))

    # Uncapped growth: a public/external fn pushes to a state array with no
    # length cap *on that array* (a `require(...other.length...)` elsewhere must
    # not suppress a genuinely uncapped array).
    if has_public:
        for arr in sorted(growable):
            if _array_length_capped(text, arr):
                continue
            push_m = re.search(rf"\b{re.escape(arr)}\.push\s*\(", text)
            if push_m is None:
                continue
            hotspots.append(GasHotspot(
                file=rel, line=_line_of(text, push_m.start()), kind="unbounded-growth",
                growthClass="O(n)-user",
                function=_enclosing_function(text, push_m.start()),
                snippet=text[push_m.start():push_m.end()].strip(),
                severity="medium",
                rationale=(
                    f"'{arr}' is grown by a public/external function with no "
                    f"length cap; an attacker can inflate it to brick iterators"
                ),
            ))
    return hotspots


def _harness(hotspots: list[GasHotspot]) -> str:
    lines = [
        "// SPDX-License-Identifier: MIT",
        "// Auto-generated gas-scaling harness (Phase 5.11).",
        "// Calls each hotspot with increasing input sizes and records the gas curve;",
        "// emit results to p5_dynamic_analysis/gas-curves.json to fold in a DoS threshold.",
        "pragma solidity ^0.8.0;",
        "",
        'import "forge-std/Test.sol";',
        "",
        "contract GasScaling is Test {",
        "    uint256[] internal sizes = [1, 8, 64, 256, 1024];",
        "",
        "    function setUp() public {",
        "        // TODO: deploy the target and any prerequisite state",
        "    }",
    ]
    for h in hotspots:
        ident = re.sub(r"[^A-Za-z0-9_]", "_", f"{h.function}_{h.line}") or "hotspot"
        lines += [
            "",
            f"    // {h.kind} [{h.growthClass}] at {h.file}:{h.line} — {h.function}()",
            f"    function test_gasScaling_{ident}() public {{",
            "        for (uint256 i = 0; i < sizes.length; i++) {",
            "            uint256 g0 = gasleft();",
            f"            // TODO: call {h.function}(...) with input of size sizes[i]",
            "            uint256 used = g0 - gasleft();",
            '            emit log_named_uint("size", sizes[i]);',
            '            emit log_named_uint("gas", used);',
            "        }",
            "    }",
        ]
    lines += ["}", ""]
    return "\n".join(lines)


def _load_curves(output_dir: Path | None, block_gas_limit: int) -> list[GasScalingResult]:
    """Fold a ``gas-curves.json`` interchange file, if present.

    Shape: ``{"curves": [{"hotspotId"|"function", "points": [{"inputSize","gasUsed"}]}]}``.
    """
    if output_dir is None:
        return []
    path = phase_output_dir(output_dir, "p5_dynamic_analysis") / "gas-curves.json"
    if not path.is_file():
        return []
    try:
        raw = json.loads(path.read_text(errors="replace"))
    except (json.JSONDecodeError, ValueError, OSError):
        return []
    gate = block_gas_limit // 2  # half the block is already unhealthy
    out: list[GasScalingResult] = []
    for c in (raw.get("curves") if isinstance(raw, dict) else raw) or []:
        if not isinstance(c, dict):
            continue
        points = [
            GasCurvePoint(inputSize=int(p.get("inputSize", 0)), gasUsed=int(p.get("gasUsed", 0)))
            for p in c.get("points", []) if isinstance(p, dict)
        ]
        # Sort by input size so `crossesLimitAt` is the *minimal* crossing input,
        # not whichever point the interchange file happened to list first.
        points.sort(key=lambda p: p.inputSize)
        crosses = 0
        for p in points:
            if p.gasUsed >= gate:
                crosses = p.inputSize
                break
        out.append(GasScalingResult(
            hotspotId=str(c.get("hotspotId", "")),
            function=str(c.get("function", "")),
            curve=points, crossesLimitAt=crosses, blockGasLimit=block_gas_limit,
        ))
    return out


def _read_gas_figures(path: Path) -> dict[str, int]:
    """Read per-function gas from a JSON interchange file.

    Tolerant of three shapes: ``{"functions": {name: gas}}``,
    ``{"entries": [{"function"|"test", "gasUsed"|"gas"}]}``, or a bare
    ``{name: gas}`` mapping. Returns ``{}`` when absent or unreadable.
    """
    if not path.is_file():
        return {}
    try:
        raw = json.loads(path.read_text(errors="replace"))
    except (json.JSONDecodeError, ValueError, OSError):
        return {}
    figures: dict[str, int] = {}
    if isinstance(raw, dict) and isinstance(raw.get("functions"), dict):
        source: dict = raw["functions"]
        for name, gas in source.items():
            try:
                figures[str(name)] = int(gas)
            except (TypeError, ValueError):
                continue
        return figures
    entries = raw.get("entries") if isinstance(raw, dict) else None
    if isinstance(entries, list):
        for e in entries:
            if not isinstance(e, dict):
                continue
            name = e.get("function") or e.get("test")
            gas = e.get("gasUsed", e.get("gas"))
            if name is None or gas is None:
                continue
            try:
                figures[str(name)] = int(gas)
            except (TypeError, ValueError):
                continue
        return figures
    if isinstance(raw, dict):
        for name, gas in raw.items():
            try:
                figures[str(name)] = int(gas)
            except (TypeError, ValueError):
                continue
    return figures


def _parse_gas_snapshot(text: str) -> dict[str, int]:
    """Parse a Foundry ``.gas-snapshot`` file (``Label (gas: N)`` per line)."""
    figures: dict[str, int] = {}
    for line in text.splitlines():
        m = _SNAPSHOT_LINE_RE.match(line.strip())
        if m:
            figures[m.group(1).strip()] = int(m.group(2))
    return figures


def _load_gas_baseline(repo: Path, output_dir: Path | None) -> dict[str, int]:
    """Load the committed regression baseline.

    Prefers a JSON ``gas-baseline.json`` override under the output dir, then the
    Foundry-native ``.gas-snapshot`` committed at the repo root (doc 5.11 §11.2's
    regression reference). Returns ``{}`` when no baseline is provided.
    """
    if output_dir is not None:
        figures = _read_gas_figures(
            phase_output_dir(output_dir, "p5_dynamic_analysis") / "gas-baseline.json"
        )
        if figures:
            return figures
    snap = repo / ".gas-snapshot"
    if snap.is_file():
        try:
            return _parse_gas_snapshot(snap.read_text(errors="replace"))
        except OSError:
            return {}
    return {}


def _compare_gas(
    current: dict[str, int], baseline: dict[str, int], tolerance_pct: float,
) -> tuple[list[GasRegressionEntry], int]:
    """Diff *current* per-function gas against *baseline*.

    A function is a regression when its gas grows by more than *tolerance_pct*.
    Functions with no baseline entry are recorded (delta 0, never a regression) —
    they are new measurements, not regressions.
    """
    entries: list[GasRegressionEntry] = []
    regressions = 0
    for fn in sorted(current):
        cur = current[fn]
        base = baseline.get(fn)
        if base is None:
            entries.append(GasRegressionEntry(function=fn, currentGas=cur))
            continue
        delta = cur - base
        pct = (delta / base * 100.0) if base else 0.0
        regressed = pct > tolerance_pct
        if regressed:
            regressions += 1
        entries.append(GasRegressionEntry(
            function=fn, baselineGas=base, currentGas=cur,
            deltaGas=delta, deltaPct=round(pct, 2), regressed=regressed,
        ))
    return entries, regressions


def _gas_regression(
    repo: Path, output_dir: Path | None, tolerance_pct: float,
) -> GasRegressionReport:
    """Record current per-function gas and diff it against a committed baseline.

    Degrades gracefully: no current snapshot -> ``none``; a current snapshot but
    no baseline -> ``recorded`` (first run just records, no false regression);
    both present -> ``compared`` with per-function deltas and regression flags.
    """
    current = (
        _read_gas_figures(phase_output_dir(output_dir, "p5_dynamic_analysis") / "gas-snapshot.json")
        if output_dir is not None else {}
    )
    if not current:
        return GasRegressionReport(status="none", tolerancePct=tolerance_pct)

    baseline = _load_gas_baseline(repo, output_dir)
    if not baseline:
        entries = [
            GasRegressionEntry(function=fn, currentGas=current[fn])
            for fn in sorted(current)
        ]
        return GasRegressionReport(
            status="recorded", tolerancePct=tolerance_pct,
            baselineFunctions=0, entries=entries, regressions=0,
            notes=(
                f"no committed baseline — recorded {len(entries)} function(s); "
                "commit .gas-snapshot to gate future runs"
            ),
        )

    entries, regressions = _compare_gas(current, baseline, tolerance_pct)
    return GasRegressionReport(
        status="compared", tolerancePct=tolerance_pct,
        baselineFunctions=len(baseline), entries=entries, regressions=regressions,
        notes=(
            f"{regressions} gas regression(s) over {tolerance_pct:g}% across "
            f"{len(entries)} function(s) vs the committed baseline"
        ),
    )


def run_gas_dos_testing(
    repo: Path,
    *,
    scope: dict | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    block_gas_limit: int = _DEFAULT_BLOCK_GAS_LIMIT,
    max_hotspots: int = _DEFAULT_MAX_HOTSPOTS,
    gas_regression_tolerance_pct: float = _DEFAULT_GAS_TOLERANCE_PCT,
) -> dict:
    """Scan for gas-scaling / DoS hotspots and scaffold a gas-scaling harness.

    Also folds a **gas-regression diff** (doc 5.11 §11.2, test-type #1): a current
    ``gas-snapshot.json`` is compared per-function against a committed baseline
    (a ``.gas-snapshot`` at the repo root or a ``gas-baseline.json`` override),
    flagging functions whose gas grew beyond *gas_regression_tolerance_pct*.

    Returns a ``GasDosResults`` payload. Degrades gracefully with no Foundry
    (status ``planned``), records without flagging when no baseline is provided,
    and never invokes tools when *skip_tools*.
    """
    sol_files = _in_scope_sol_files(repo, scope)
    hotspots: list[GasHotspot] = []
    for rel in sol_files:
        try:
            text = (repo / rel).read_text(errors="replace")
        except OSError:
            continue
        hotspots.extend(_scan_file(rel, text))

    hotspots.sort(key=lambda h: (-severity_rank(h.severity), h.file, h.line))
    dropped = max(0, len(hotspots) - max_hotspots)
    hotspots = hotspots[:max_hotspots]
    for i, h in enumerate(hotspots, start=1):
        h.id = f"G{i:04d}"

    harness_path = ""
    if output_dir is not None and hotspots:
        hdir = phase_output_dir(output_dir, "p5_dynamic_analysis") / "gas-harness"
        hdir.mkdir(parents=True, exist_ok=True)
        hpath = hdir / "GasScaling.t.sol"
        hpath.write_text(_harness(hotspots[:20]))
        harness_path = str(hpath)

    tool_invoked = False
    if not skip_tools and runner.which("forge") and hotspots:
        try:
            runner.run(["forge", "build"], cwd=repo, timeout=600)
        except Exception:  # noqa: BLE001 — tool failure must not break the plan
            pass
        tool_invoked = True

    scaling = _load_curves(output_dir, block_gas_limit)
    regression = _gas_regression(repo, output_dir, gas_regression_tolerance_pct)
    status = "run" if (scaling or regression.status != "none") else "planned"

    high = sum(1 for h in hotspots if h.severity == "high")
    notes = (
        f"{len(hotspots)} gas/DoS hotspot(s) across {len(sol_files)} file(s) "
        f"({high} high)"
    )
    if dropped:
        notes += f"; {dropped} lower-severity hotspot(s) beyond the cap not shown"
    if scaling:
        crossed = [s for s in scaling if s.crossesLimitAt]
        notes += (
            f"; harness ran, {len(crossed)} hotspot(s) cross the gas gate"
        )
    elif not runner.which("forge"):
        notes += "; forge not on PATH — static plan + harness scaffold only"
    if regression.status == "compared":
        notes += f"; {regression.regressions} gas regression(s) vs baseline"
    elif regression.status == "recorded":
        notes += "; gas baseline recorded (first run)"

    result = GasDosResults(
        status=status,
        toolInvoked=tool_invoked,
        filesAnalyzed=len(sol_files),
        blockGasLimit=block_gas_limit,
        hotspots=hotspots,
        scalingResults=scaling,
        gasRegression=regression,
        harnessScaffoldPath=harness_path,
        notes=notes,
    )
    return result.to_dict()


_MAX_FOLDED_HOTSPOTS = 5


def summarize_for_test_results(result: dict | None) -> dict | None:
    """Compact gas/DoS summary for folding into ``test-results.json``.

    Ranked hotspots plus any measured scaling curves (input size at which gas
    crosses the block-gas gate). Returns None when there is no gas evidence
    (absent/empty result) so the fold is a clean no-op. (#1277)
    """
    if not result or not isinstance(result, dict):
        return None
    hotspots = [h for h in (result.get("hotspots") or []) if isinstance(h, dict)]
    scaling = [s for s in (result.get("scalingResults") or []) if isinstance(s, dict)]
    if not hotspots and not scaling:
        return None
    return {
        "status": result.get("status") or "planned",
        "blockGasLimit": int(result.get("blockGasLimit") or 0),
        "hotspotCount": len(hotspots),
        "topHotspots": [
            {
                "id": h.get("id") or "",
                "file": h.get("file") or "",
                "line": int(h.get("line") or 0),
                "kind": h.get("kind") or "",
                "growthClass": h.get("growthClass") or "",
                "function": h.get("function") or "",
                "severity": h.get("severity") or "",
            }
            for h in hotspots[:_MAX_FOLDED_HOTSPOTS]
        ],
        "scalingResults": [
            {
                "hotspotId": s.get("hotspotId") or "",
                "function": s.get("function") or "",
                "crossesLimitAt": int(s.get("crossesLimitAt") or 0),
                "blockGasLimit": int(s.get("blockGasLimit") or 0),
            }
            for s in scaling
        ],
    }


def fold_into_test_results(existing: dict | None, result: dict) -> dict:
    """Fold a compact gas/DoS summary onto a ``test-results.json`` dict.

    Sets ``gasDosSummary`` (top hotspots + scaling results) so a gas-griefing
    finding's severity can be corroborated from the artefact p7/p8 already read.
    No-op on absent/empty gas results. (#1277)"""
    data = dict(existing) if existing else DynamicAnalysisResults().to_dict()
    summary = summarize_for_test_results(result)
    if summary is not None:
        data["gasDosSummary"] = summary
    return data
