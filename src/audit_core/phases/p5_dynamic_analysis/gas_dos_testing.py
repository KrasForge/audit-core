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
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core import runner
from audit_core.models import (
    GasCurvePoint,
    GasDosResults,
    GasHotspot,
    GasScalingResult,
)

PHASE = "gas-dos-test"

_DEFAULT_BLOCK_GAS_LIMIT = 30_000_000
_DEFAULT_MAX_HOTSPOTS = 200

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
_LENGTH_CAP = re.compile(r"require\s*\([^;]*\.length")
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


def _growth_class(condition: str, growable: set[str]) -> str:
    if ".length" in condition:
        base = re.search(r"(\w+)\.length", condition)
        if base and base.group(1) in growable:
            return "O(n)-user"
        return "O(n)-bounded"
    # A bare numeric bound (`i < 8`) is constant; anything else scales with input.
    if re.search(r"[<>]=?\s*\d+\b", condition):
        return "O(1)"
    return "O(n)-bounded"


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
        condition = _paren_content(text, paren) if paren != -1 else ""
        body_info = _brace_body(text, lm.start())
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
    # length cap anywhere in the file.
    if has_public and not _LENGTH_CAP.search(text):
        for arr in sorted(growable):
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


_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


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
    path = output_dir / "p5_dynamic_analysis" / "gas-curves.json"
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


def run_gas_dos_testing(
    repo: Path,
    *,
    scope: dict | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    block_gas_limit: int = _DEFAULT_BLOCK_GAS_LIMIT,
    max_hotspots: int = _DEFAULT_MAX_HOTSPOTS,
) -> dict:
    """Scan for gas-scaling / DoS hotspots and scaffold a gas-scaling harness.

    Returns a ``GasDosResults`` payload. Degrades gracefully with no Foundry
    (status ``planned``) and never invokes tools when *skip_tools*.
    """
    sol_files = _in_scope_sol_files(repo, scope)
    hotspots: list[GasHotspot] = []
    for rel in sol_files:
        try:
            text = (repo / rel).read_text(errors="replace")
        except OSError:
            continue
        hotspots.extend(_scan_file(rel, text))

    hotspots.sort(key=lambda h: (_SEVERITY_ORDER.get(h.severity, 3), h.file, h.line))
    dropped = max(0, len(hotspots) - max_hotspots)
    hotspots = hotspots[:max_hotspots]
    for i, h in enumerate(hotspots, start=1):
        h.id = f"G{i:04d}"

    harness_path = ""
    if output_dir is not None and hotspots:
        hdir = output_dir / "p5_dynamic_analysis" / "gas-harness"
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
    status = "run" if scaling else "planned"

    high = sum(1 for h in hotspots if h.severity == "high")
    notes = (
        f"{len(hotspots)} gas/DoS hotspot(s) across {len(sol_files)} file(s) "
        f"({high} high)"
    )
    if dropped:
        notes += f"; {dropped} lower-severity hotspot(s) beyond the cap not shown"
    if status == "run":
        crossed = [s for s in scaling if s.crossesLimitAt]
        notes += (
            f"; harness ran, {len(crossed)} hotspot(s) cross the gas gate"
        )
    elif not runner.which("forge"):
        notes += "; forge not on PATH — static plan + harness scaffold only"

    result = GasDosResults(
        status=status,
        toolInvoked=tool_invoked,
        filesAnalyzed=len(sol_files),
        blockGasLimit=block_gas_limit,
        hotspots=hotspots,
        scalingResults=scaling,
        harnessScaffoldPath=harness_path,
        notes=notes,
    )
    return result.to_dict()
