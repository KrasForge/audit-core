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
from audit_core.artifact_io import write_text
from audit_core.dyn_dedupe import dedupe_dynamic_results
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
from audit_core.phases.p5_dynamic_analysis.invariant_harness import _blank_sol
from audit_core.sol_scope import in_scope_sol_files, select_sol_sources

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
# The collection is captured *through* any index/key access, so a push into a
# per-user list — ``activeTransactionBlocks[user].push(x)``, where the character
# before ``.push`` is ``]`` — attributes growth to the mapping rather than
# matching nothing. Without this the collection never entered ``growable`` and
# its loop could not be classified caller-growable. (#3306)
_PUSH = re.compile(r"(\w+)\s*(?:\[[^\]]*\]\s*)*\.push\s*\(")
# An explicit numeric *upper* bound (`i < 100`, `i <= 8`) caps the iteration
# count. `<`/`<=` only — `> 0` is a decreasing loop's lower bound, not a cap.
_NUMERIC_CAP = re.compile(r"<=?\s*\d+\b")
_STATE_ARRAY = re.compile(
    r"^\s*[\w.\[\]]+\[\]\s+(?:public|private|internal)?\s*\w+\s*;", re.MULTILINE
)
# A mapping whose *value* is a dynamic array — ``mapping(address => uint256[])
# activeTransactionBlocks;``. This is the commonest caller-growable collection
# there is (a per-user list), and matching only the bare ``T[] name;`` spelling
# missed all of them: on Connext NXTP the unbounded per-user array whose full
# rewrite costs a measured 3,027 gas *per element* — the mechanism behind a
# permanent, unrecoverable fund freeze — produced zero hotspots. (#3306)
_STATE_ARRAY_MAPPING = re.compile(
    r"^\s*mapping\s*\(.*?\[\]\s*\)\s*(?:public|private|internal)?\s*(\w+)\s*;",
    re.MULTILINE | re.DOTALL,
)
_PUBLIC_FN = re.compile(r"\bfunction\s+\w+\s*\([^)]*\)[^{;]*\b(public|external)\b")
# A dynamic-array parameter (`address[] calldata users`, `uint256[] memory ids`).
# Fixed-size arrays (`uint256[8]`) are excluded — their `.length` is constant.
_ARRAY_PARAM_RE = re.compile(r"[\w.]+\[\]\s*(?:calldata|memory|storage)?\s*(\w+)")


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _in_scope_sol_files(repo: Path, scope: dict | None) -> list[str]:
    """In-scope ``.sol`` files, relative to *repo*. See :mod:`audit_core.sol_scope`.

    The exclusion list used to be matched as an unanchored, case-sensitive
    substring of the whole path, so ``src/latest/…``, ``src/mylib/…`` and
    ``src/protest/…`` were silently dropped while ``src/Mocks/…`` was kept.
    (#2318)
    """
    return in_scope_sol_files(repo, scope)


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


def _function_start(text: str, index: int) -> int:
    """Offset where the function enclosing *index* begins (0 when none)."""
    start = 0
    for m in _FUNC_RE.finditer(text, 0, index):
        start = m.start()
    return start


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


#: ``uint256 newLength = someArray.length - 1;`` — a local bound to a collection
#: length. The loop then reads ``i < newLength + 1``, which mentions no
#: ``.length`` at all.
_LEN_ALIAS_RE = re.compile(
    r"\b(?:u?int\d*)\s+(\w+)\s*=\s*([^;]*?\.length[^;]*);"
)


def _resolve_length_aliases(condition: str, scope: str) -> str:
    """Inline local ``.length`` aliases into *condition*.

    A loop bound reached through a local reads as constant to a textual
    classifier: ``removeUserActiveBlocks`` computes
    ``uint256 newLength = activeTransactionBlocks[user].length - 1;`` and then
    loops ``i < newLength + 1``. With no ``.length`` in the condition the growth
    class fell through to ``O(n)-bounded``, so the unbounded per-user array that
    permanently bricks a victim's exit was never classified ``O(n)-user`` and
    never reported. One level of substitution is enough for the idiom and keeps
    this terminating. (#3306)
    """
    for m in _LEN_ALIAS_RE.finditer(scope):
        local, expr = m.group(1), m.group(2)
        if re.search(rf"\b{re.escape(local)}\b", condition):
            condition = re.sub(
                rf"\b{re.escape(local)}\b", f"({expr})", condition,
            )
    return condition


#: `i < n` / `i <= n` where the bound is a bare identifier rather than a
#: literal or a `.length`.
_IDENT_BOUND_RE = re.compile(r"[<>]=?\s*([A-Za-z_]\w*)\s*(?:;|\)|&|\||$)")

#: `n += 1` / `n++` / `n = n + 1` — the counter grows.
def _counter_grows(text: str, name: str) -> bool:
    esc = re.escape(name)
    return bool(re.search(
        rf"(?<![\w.]){esc}\s*(?:\+\+|\+=)|(?<![\w.]){esc}\s*=\s*{esc}\s*\+", text))


def _counter_capped(text: str, name: str) -> bool:
    """Whether a ``require``/``if``-revert bounds *name* from above."""
    esc = re.escape(name)
    return bool(re.search(
        rf"\brequire\s*\([^;)]*(?<![\w.]){esc}\s*[<>]=?", text)
        or re.search(rf"\brequire\s*\([^;)]*[<>]=?\s*{esc}\b", text))


def _growth_class(condition: str, growable: set[str], text: str = "") -> str:
    # An explicit numeric upper bound (`i < arr.length && i < 100`) caps the
    # iteration count regardless of any `.length` term — it never scales with
    # caller input, so classify it constant before the `.length` heuristic.
    if _NUMERIC_CAP.search(condition):
        return "O(1)"
    if ".length" in condition:
        # Allow index/key access between the collection and ``.length``:
        # ``activeTransactionBlocks[user].length`` has ``]`` immediately before
        # ``.length``, so a bare ``(\w+)\.length`` matched nothing and every
        # per-user collection classified as merely bounded. (#3306)
        base = re.search(r"(\w+)\s*(?:\[[^\]]*\]\s*)*\.length", condition)
        if base and base.group(1) in growable:
            return "O(n)-user"
        return "O(n)-bounded"
    # A bare numeric bound (`i < 8`) is constant; anything else scales with input.
    if re.search(r"[<>]=?\s*\d+\b", condition):
        return "O(1)"
    # A loop bounded by a mutable STATE COUNTER that some externally-reachable
    # function increments, and that nothing caps, is unbounded — and it used to
    # land in `O(n)-bounded`, which emits no hotspot at all unless the body also
    # writes storage or makes an external call. On a staking target the two
    # `for (i = 0; i < validatorsN; ++i)` read paths — the protocol's ONLY read
    # paths, over a counter `addValidator` increments with no cap — produced
    # silence, because their bodies only fill memory arrays. An uncapped counter
    # was indistinguishable from a genuinely bounded one. (#3656)
    for bound in _IDENT_BOUND_RE.findall(condition):
        if text and _counter_grows(text, bound) and not _counter_capped(text, bound):
            return "O(n)-state"
    return "O(n)-bounded"


def _array_length_capped(text: str, arr: str) -> bool:
    """True when a ``require(... <arr>.length ...)`` caps *arr* specifically.

    Scoped per-array so a length cap on one array doesn't mask an uncapped
    sibling in the same file."""
    return bool(
        re.search(rf"require\s*\([^;]*\b{re.escape(arr)}\.length", text)
    )


_MEMORY_ARRAY_DECL = re.compile(r"[\w.]+\[\]\s+memory\s+(\w+)")
_FN_VISIBILITY_RE = re.compile(
    r"\bfunction\s+(\w+)\s*\((?:[^()]|\([^()]*\))*\)([^{;]*)")


def _externally_reachable_at(text: str, index: int) -> bool:
    """True when the function containing *index* is ``public``/``external``. (#2307)

    ``has_public`` used to be true if the *file* contained any public/external
    function — not the one performing the ``.push`` — while the emitted rationale
    asserted the array "is grown by a public/external function … an attacker can
    inflate it". A contract whose only external entry point is a ``view`` and
    whose array is grown solely by an ``internal`` helper got a hotspot claiming
    attacker-controlled growth that cannot occur, stated as a checked fact.
    """
    visibility = ""
    for m in _FN_VISIBILITY_RE.finditer(text):
        if m.start() > index:
            break
        visibility = m.group(2)
    return bool(re.search(r"\b(?:public|external)\b", visibility)) and not re.search(
        r"\b(?:view|pure)\b", visibility)


def _memory_arrays(text: str, index: int) -> set[str]:
    """Names of ``T[] memory`` locals declared in the function around *index*.

    ``_STORAGE_WRITE`` matches any indexed assignment, so the idiomatic
    map-over-calldata ``out[i] = xs[i] * 2`` over a locally allocated
    ``uint256[] memory out`` was reported as ``storage-write-in-loop`` with a
    rationale asserting "storage write per iteration" — and, because that branch
    sits ahead of the unbounded-loop one, it also masked the real concern. (#2304)
    """
    start = text.rfind("function", 0, index)
    if start == -1:
        start = 0
    return {m.group(1) for m in _MEMORY_ARRAY_DECL.finditer(text[start:index + 1])}


def _writes_storage(body: str, memory_names: set[str]) -> bool:
    """True when *body* writes storage, ignoring writes into memory locals. (#2304)"""
    if re.search(r"\.push\s*\(|\bdelete\s+\w", body):
        return True
    for m in re.finditer(r"(\w+)\[[^\]]*\]\s*=(?!=)", body):
        if m.group(1) not in memory_names:
            return True
    return False


def _scan_file(rel: str, raw_text: str) -> list[GasHotspot]:
    hotspots: list[GasHotspot] = []
    # Blank comments and string literals before any pattern matching, so a
    # commented-out design note does not become a hotspot. A
    # `// for (…) { payable(queue[i]).transfer(1); }` line produced a
    # high-severity external-call-in-loop hotspot with the push-payment-DoS
    # rationale, ranked first in gas-dos.json — and `_enclosing_function` then
    # attributed it to whatever function last appeared, possibly a `view`.
    # Blanking is length-preserving, so every `_line_of` offset still points at
    # the real source line. (#2263)
    text = _blank_sol(raw_text)
    # State arrays that a caller can grow (a public/external fn pushes to them).
    growable: set[str] = set()
    state_arrays = {
        m.group(0).strip().rstrip(";").split()[-1]
        for m in _STATE_ARRAY.finditer(text)
    } | {m.group(1) for m in _STATE_ARRAY_MAPPING.finditer(text)}
    for pm in _PUSH.finditer(text):
        # Externally reachable at the *push site*, not anywhere in the file. (#2307)
        if pm.group(1) in state_arrays and _externally_reachable_at(text, pm.start()):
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
        # Inline any local that aliases a collection length, so a bound reached
        # through a local is classified on what it actually tracks. (#3306)
        fn_start = _function_start(text, lm.start())
        growth = _growth_class(
            _resolve_length_aliases(condition, text[fn_start:lm.start()]),
            loop_growable,
            text,
        )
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
        elif _writes_storage(body, _memory_arrays(text, lm.start())):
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
        elif growth == "O(n)-state":
            hotspots.append(GasHotspot(
                file=rel, line=line, kind="unbounded-loop",
                growthClass=growth, function=fn, snippet=header_snip,
                severity="medium",
                rationale=(
                    "loop bound is a mutable state counter that an "
                    "externally-reachable function increments and nothing caps; "
                    "gas grows without limit"
                ),
            ))

    # Uncapped growth: a public/external fn pushes to a state array with no
    # length cap *on that array* (a `require(...other.length...)` elsewhere must
    # not suppress a genuinely uncapped array).
    # `growable` is now scoped to pushes that are reachable from a
    # public/external non-view function, so the rationale below states a fact
    # that was actually checked. (#2307)
    for arr in sorted(growable):
        if _array_length_capped(text, arr):
            continue
        # The SAME pattern the growth attribution used. This lookup was
        # index-INtolerant while `_PUSH` (#3306) is index-tolerant, so every
        # per-key collection — `v.unstakings[msg.sender].push(...)`, the
        # textbook attacker-inflatable queue — was detected as growable and then
        # silently dropped because the location could not be re-found. The tool
        # decided the array was uncapped and threw the decision away. (#3656)
        push_m = next(
            (m for m in _PUSH.finditer(text)
             if m.group(1) == arr and _externally_reachable_at(text, m.start())),
            None,
        )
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
    seen: set[str] = set()
    for h in hotspots:
        # File-qualified: `test_gasScaling_{function}_{line}` omitted the file, so
        # two hotspots in different files sharing a function name and line number
        # produced two identically-named functions in one contract and the whole
        # harness failed to compile (`DeclarationError: Function with same name
        # and parameter types defined twice`). The trailing counter covers the
        # residual case of two hotspots at the same file:line. (#2305)
        stem = Path(h.file).stem if h.file else ""
        ident = re.sub(
            r"[^A-Za-z0-9_]", "_", f"{stem}_{h.function}_{h.line}").strip("_")
        ident = ident or "hotspot"
        base, n = ident, 1
        while ident in seen:
            n += 1
            ident = f"{base}_{n}"
        seen.add(ident)
        lines += [
            "",
            f"    // {h.kind} [{h.growthClass}] at {h.file}:{h.line} in {h.function}()",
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
        points: list[GasCurvePoint] = []
        for pt in c.get("points", []) or []:
            if not isinstance(pt, dict):
                continue
            # The int() coercions sat outside the json.loads try/except, so a
            # `null` or non-numeric field raised straight out of
            # `run_gas_dos_testing` and aborted the whole gas-DoS tool instead
            # of degrading past one malformed point. (#2303)
            try:
                points.append(GasCurvePoint(
                    inputSize=int(pt.get("inputSize", 0)),
                    gasUsed=int(pt.get("gasUsed", 0)),
                ))
            except (TypeError, ValueError):
                continue
        # Sort by input size so `crossesLimitAt` is the *minimal* crossing input,
        # not whichever point the interchange file happened to list first.
        points.sort(key=lambda p: p.inputSize)
        # `crossesLimitAt` alone cannot express "crosses at input size 0": it was
        # initialised to 0 and 0 also meant "never", so a function already over
        # the gate at its smallest measured point — the *worst* DoS result — was
        # indistinguishable from a clean curve and then dropped by the caller's
        # truthiness filter. The boolean carries the fact; the int carries the
        # size. (#2308)
        crosses = 0
        crossed = False
        for p in points:
            if p.gasUsed >= gate:
                crosses, crossed = p.inputSize, True
                break
        out.append(GasScalingResult(
            hotspotId=str(c.get("hotspotId", "")),
            function=str(c.get("function", "")),
            curve=points, crossesLimitAt=crosses, crossesLimit=crossed,
            blockGasLimit=block_gas_limit,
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


def _gas_key(name: str) -> str:
    """Normalise a gas figure's label so the two sources actually join. (#2262)

    ``.gas-snapshot`` labels a figure ``VaultTest:test_deposit()`` while the
    ``gas-snapshot.json`` interchange file typically uses the bare
    ``test_deposit``. Joining on the exact string meant the two key spaces never
    intersected, and ``_compare_gas`` treats every non-matching function as a
    *new measurement* (delta 0, never a regression) — so a zero-overlap join was
    reported as ``status="compared" … 0 gas regression(s)``, a real regression
    reported as clean. Drop the ``Contract:`` prefix, the argument list, and
    case.
    """
    key = name.strip()
    if ":" in key:
        key = key.rsplit(":", 1)[-1]
    key = key.split("(", 1)[0]
    return key.strip().lower()


def _index_by_key(figures: dict[str, int]) -> dict[str, int]:
    """``figures`` re-keyed by :func:`_gas_key`, first entry winning. (#2262)"""
    out: dict[str, int] = {}
    for name, gas in figures.items():
        out.setdefault(_gas_key(name), gas)
    return out


def _compare_gas(
    current: dict[str, int], baseline: dict[str, int], tolerance_pct: float,
) -> tuple[list[GasRegressionEntry], int]:
    """Diff *current* per-function gas against *baseline*.

    A function is a regression when its gas grows by more than *tolerance_pct*.
    Functions with no baseline entry are recorded (delta 0, never a regression) —
    they are new measurements, not regressions. Both sides are matched on the
    normalised key (:func:`_gas_key`) so a Foundry-style
    ``VaultTest:test_deposit()`` baseline label joins the interchange file's
    ``test_deposit``. (#2262)
    """
    entries: list[GasRegressionEntry] = []
    regressions = 0
    indexed = _index_by_key(baseline)
    for fn in sorted(current):
        cur = current[fn]
        base = indexed.get(_gas_key(fn))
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
                f"no committed baseline. Recorded {len(entries)} function(s); "
                "commit .gas-snapshot to gate future runs"
            ),
        )

    entries, regressions = _compare_gas(current, baseline, tolerance_pct)
    matched = sum(1 for e in entries if e.baselineGas)
    if not matched:
        # Every current function was recorded as a "new measurement", i.e. the
        # two key spaces did not intersect at all. Reporting that as a completed
        # comparison with 0 regressions hides a real regression behind a clean
        # verdict. (#2262)
        return GasRegressionReport(
            status="no-overlap", tolerancePct=tolerance_pct,
            baselineFunctions=len(baseline), entries=entries, regressions=0,
            notes=(
                f"no function matched between the {len(baseline)} baseline and "
                f"{len(entries)} current figure(s), nothing was compared; check "
                "that the two files name functions the same way"
            ),
        )
    return GasRegressionReport(
        status="compared", tolerancePct=tolerance_pct,
        baselineFunctions=len(baseline), entries=entries, regressions=regressions,
        notes=(
            f"{regressions} gas regression(s) over {tolerance_pct:g}% across "
            f"{matched} compared function(s) vs the committed baseline "
            f"({len(entries) - matched} unmatched, recorded only)"
        ),
    )


def _relative_harness_path(
    hpath: Path, repo: Path | None, output_dir: Path | None,
) -> str:
    """A portable, relative path for a generated harness. (#2339)

    Prefers relative-to-the-audit-output-root, then relative-to-repo, and falls
    back to the basename — never the fully resolved local path, which carries
    the auditor's directory layout (and often the client's name) into artefacts
    that p8 assembles into client-facing output.
    """
    from audit_core.phase_inputs import audit_root

    bases = [audit_root(output_dir)] if output_dir else []
    if repo is not None:
        bases.append(repo)
    for base in bases:
        try:
            return str(hpath.relative_to(base))
        except ValueError:
            continue
    return hpath.name


_GROWABLE_QUESTION = (
    "Can an unprivileged caller grow the collection this code iterates or "
    "pushes to until processing it exceeds the block gas limit? Look at who "
    "can call the functions that add to it: an onlyOwner / role-gated writer "
    "is not an unprivileged caller.")

_DOS_SEVERITY_LEVELS = (
    "informational: bounded in practice or only the operator can grow it",
    "low: growth is possible but costly and recoverable",
    "medium: an attacker can degrade a function, with a recovery path",
    "high: an attacker can permanently brick a function that moves or "
    "releases value",
)

_DOS_SEVERITY = (
    "How severe is this gas / DoS hotspot on this target, given who can grow "
    "the structure and whether a caller can recover once it is stuck?")


def _array_writers(text: str, snippet: str) -> list[str]:
    """Signatures of the functions that push to an array the hotspot names.

    The signature, not the body: the modifiers on it (``onlyOwner``, a role
    check) are what decides whether an unprivileged caller can grow the array.
    Pure.
    """
    names = set(re.findall(r"(\w+)\s*(?:\[[^\]]*\]\s*)*\.(?:length|push)\b", snippet))
    if not names:
        return []
    from audit_core.source_bodies import match_brace

    out: list[str] = []
    for m in re.finditer(r"\bfunction\s+\w+\s*\([^)]*\)[^{;]*\{", text):
        body = text[m.end(): match_brace(text, m.end() - 1)]
        pushed = {p.group(1) for p in _PUSH.finditer(body)}
        if pushed & names:
            out.append(" ".join(m.group(0).rstrip("{").split()))
    return out[:12]


def order_hotspots(
    hotspots: list[GasHotspot], *, repo: Path, output_dir: Path | None,
) -> list[GasHotspot]:
    """Order the hotspots by growth, recovery and a severity Score. (#3789)

    Each regex kind maps to a fixed grade, so a loop over an array only the
    owner can grow was graded and ranked like one any caller can grow. One
    request per hotspot asks "can an unprivileged caller grow this past the
    limit?", "can a caller recover once it is stuck?" (the question 7.11
    shares) and a severity Score, with the enclosing function, the array's
    writers and the contract skeleton in state. A hotspot the model says no
    caller can grow sorts after the rest; inside each group the Score orders.
    ``severity`` and the list itself are not changed; the fixed grade sits
    beside the Score as ``heuristicValue``. Off: returns *hotspots* as given.
    """
    from audit_core import jev
    from audit_core.jev import Noul, Question, Score
    from audit_core.jev_questions import DOS_RECOVERABLE
    from audit_core.jev_state import function_state
    from audit_core.phases.p5_dynamic_analysis import jev_p5

    if not jev.enabled() or not hotspots:
        return hotspots
    texts: dict[str, str] = {}
    requests = []
    qs: dict[str, Question] = {
        "growable": Noul(_GROWABLE_QUESTION, true="an unprivileged caller can",
                         false="only a privileged role, or nobody, can"),
        "recoverable": DOS_RECOVERABLE,
        "severity": Score(_DOS_SEVERITY, _DOS_SEVERITY_LEVELS),
    }
    for h in hotspots:
        if h.file not in texts:
            try:
                texts[h.file] = _blank_sol((repo / h.file).read_text(errors="replace"))
            except OSError:
                texts[h.file] = ""
        ctx = {"hotspot": {"kind": h.kind, "growthClass": h.growthClass,
                           "rationale": h.rationale, "snippet": h.snippet},
               "arrayWriters": _array_writers(texts[h.file], h.snippet)}
        state = function_state(repo, h.file, h.line, context=ctx)
        if "skippedReason" in state:
            state = {"file": h.file, "line": h.line, **ctx}
        requests.append((state, qs, f"p5_dynamic_analysis/gas-dos.json#hotspots[{h.id}]"))
    results = jev_p5.ask_rows(requests, output_dir=output_dir)
    keys: dict[str, tuple[int, float]] = {}
    for h, res in zip(hotspots, results, strict=True):
        if not res:
            continue
        rec: dict = {}
        grow, recover, sev = res.get("growable"), res.get("recoverable"), res.get("severity")
        if grow is not None:
            rec["growable"] = grow.record(state=jev.noul_state(grow))
        if recover is not None:
            rec["recoverable"] = recover.record(state=jev.noul_state(recover))
        if sev is not None:
            rec["severity"] = sev.record(heuristicValue=h.severity)
        h.jev = {**h.jev, **rec}
        keys[h.id] = (1 if grow is not None and jev.noul_state(grow) == "no" else 0,
                      -float(sev.value) if sev is not None else 0.0)
    if not keys:
        return hotspots
    pos = {h.id: i for i, h in enumerate(hotspots)}
    return sorted(hotspots, key=lambda h: (*keys.get(h.id, (0, 0.0)), pos[h.id]))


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
    # Surface what the scope filter dropped: a silent exclusion made
    # `filesAnalyzed` under-report with no indication anything was skipped.
    # (#2318)
    selection = select_sol_sources(repo, scope)
    sol_files = selection.files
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
    # The cap and the ids come from the regex order above, so the hotspot list
    # has the same length and locations with or without the model; only the
    # order of what survived the cap can change. (#3789)
    hotspots = order_hotspots(hotspots, repo=repo, output_dir=output_dir)

    harness_path = ""
    if output_dir is not None and hotspots:
        hdir = phase_output_dir(output_dir, "p5_dynamic_analysis") / "gas-harness"
        hdir.mkdir(parents=True, exist_ok=True)
        hpath = hdir / "GasScaling.t.sol"
        write_text(hpath, _harness(hotspots[:20]))
        # Repo-/output-relative, like every other p5 harness writer. The fully
        # resolved local path leaked the auditor's directory layout — and the
        # client name in it — into gas-dos.json, which p8 assembles into
        # client-facing output. (#2339)
        harness_path = _relative_harness_path(hpath, repo, output_dir)

    tool_invoked = False
    build_ok: bool | None = None
    if not skip_tools and runner.which("forge") and hotspots:
        # NB: this builds the TARGET REPO, not the harness above — the harness is
        # written under the audit output dir, outside the compiled source paths,
        # so it is not part of this build and this is not a smoke test of it.
        # The outcome used to be discarded inside a bare `except: pass` while
        # `toolInvoked: true` implied the harness had been exercised. (#2335)
        try:
            proc = runner.run(["forge", "build"], cwd=repo, timeout=600)
            build_ok = proc.returncode == 0
        except Exception:  # noqa: BLE001 — tool failure must not break the plan
            build_ok = False
        tool_invoked = True

    scaling = _load_curves(output_dir, block_gas_limit)
    regression = _gas_regression(repo, output_dir, gas_regression_tolerance_pct)
    # `regression.status != "none"` treated "recorded" — the first-run case that
    # explicitly makes NO comparison — as a completed run, so a repo with a
    # gas-snapshot but no committed baseline read as an executed DoS lane even
    # though nothing was measured and nothing compared. Only a measured curve or
    # a real comparison counts. (#2306)
    status = "run" if (scaling or regression.status == "compared") else "planned"

    high = sum(1 for h in hotspots if h.severity == "high")
    notes = (
        f"{len(hotspots)} gas/DoS hotspot(s) across {len(sol_files)} file(s) "
        f"({high} high)"
    )
    if dropped:
        notes += f"; {dropped} lower-severity hotspot(s) beyond the cap not shown"
    if scaling:
        crossed = [s for s in scaling if s.crossesLimit]
        notes += (
            f"; harness ran, {len(crossed)} hotspot(s) cross the gas gate"
        )
    elif not runner.which("forge"):
        notes += "; forge not on PATH, static plan + harness scaffold only"
    if regression.status == "compared":
        notes += f"; {regression.regressions} gas regression(s) vs baseline"
    elif regression.status == "recorded":
        notes += "; gas baseline recorded (first run), nothing compared"
    elif regression.status == "no-overlap":
        notes += "; baseline and current figures share no function, not compared"
    if tool_invoked:
        # Say what was actually built. (#2335)
        notes += (
            "; `forge build` ran on the target repo"
            + ("" if build_ok else " and failed")
            + ", so the generated harness is not part of that build"
        )

    # Zero hotspots because no file was in scope reads exactly like zero
    # hotspots across a clean tree. Say which. (#3698)
    blind = selection.empty_selection_note("The 0-hotspot result stands only")
    if blind:
        notes = f"{blind} {notes}"

    result = GasDosResults(
        status=status,
        toolInvoked=tool_invoked,
        filesAnalyzed=len(sol_files),
        blockGasLimit=block_gas_limit,
        hotspots=hotspots,
        scalingResults=scaling,
        gasRegression=regression,
        harnessScaffoldPath=harness_path,
        excludedFiles=[
            f"{path} ({reason})" for path, reason in sorted(selection.excluded.items())
        ],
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
                # Carried so a downstream consumer can tell "crosses at input
                # size 0" from "never crosses" — 0 means both in the int. (#2308)
                "crossesLimit": bool(s.get("crossesLimit")),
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
    # Idempotent: folding the same run twice (halmos_check then
    # formal_verify, or a re-run while tuning) must not duplicate a
    # violation or a proven property. (#2254, #2295)
    return dedupe_dynamic_results(data)
