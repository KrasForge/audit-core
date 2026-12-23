"""Directed symbolic PoC-input synthesis — solve for a finding's triggering input (p5→p6) (#2111).

The pipeline's contract is "every reported finding ships a runnable PoC," but the
finding→PoC step is manual. Symbolic execution is the paradigm that *solves for the
triggering input* — the witness-finding dual of the z3 usage in G4 / refinement
(#2107) and invariant discharge (#2014), which prove *absence*. audit-core already
wraps Halmos (symbolic EVM); this is a narrow, goal-directed use of it.

The trick: Halmos makes every parameter of a ``check_*`` function symbolic, and
returns a **counterexample** when an assertion can fail. So to *solve for* the input
that reaches a finding's bug condition ``B``, we emit a check that drives the sink
with symbolic params and asserts ``!B`` — Halmos's counterexample is then exactly
the calldata that makes ``B`` hold, i.e. the triggering witness. That solved model
seeds the p6 scaffold (``exploit_prep``), turning a suspected finding into a
concrete, compiling PoC input.

Deliberately scoped to *per-finding* PoC synthesis, not whole-program property
checking (Halmos already does that in p5). Test generation + counterexample parsing
are pure-Python and always run; the Halmos invocation is behind graceful degradation
and no-ops with a reason when the binary is absent.
"""

# Not connected yet: no command or tool reaches this module.

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.runner import run, save_raw, which

_HALMOS = "halmos"


@dataclass(frozen=True, slots=True)
class FindingSink:
    """The location + condition characterizing a finding, as Halmos input.

    ``bug_condition`` is a Solidity boolean expression that is *true* in the bad
    state (e.g. ``target.totalBorrowed() > target.totalCollateral()``); the
    synthesized check solves for params that make it hold.
    """

    contract: str
    function: str
    params: tuple[tuple[str, str], ...]  # (solidity_type, name)
    bug_condition: str
    setup: tuple[str, ...] = ()  # extra setUp() lines (funding, approvals, warp)
    import_path: str = ""  # e.g. "src/Vault.sol"


@dataclass(frozen=True, slots=True)
class SolvedInput:
    """The concrete input Halmos solved for (or why none was produced)."""

    status: str  # solved | proven-safe | skipped | error
    assignments: dict[str, str] = field(default_factory=dict)
    skipped_reason: str = ""

    @property
    def solved(self) -> bool:
        return self.status == "solved"

    def to_dict(self) -> dict:
        d: dict = {"status": self.status, "assignments": dict(self.assignments)}
        if self.skipped_reason:
            d["skippedReason"] = self.skipped_reason
        return d


@dataclass(frozen=True, slots=True)
class SynthResult:
    """A synthesized query test plus the solved input (when a checker ran)."""

    query_test: str
    solved: SolvedInput
    poc: str = ""

    def to_dict(self) -> dict:
        return {"queryTest": self.query_test, "solved": self.solved.to_dict(), "poc": self.poc}


def _ident(name: str) -> str:
    ident = re.sub(r"\W+", "_", name).strip("_")
    return ident or "fn"


# ---------------------------------------------------------------------------
# Query-test generation
# ---------------------------------------------------------------------------


def build_query_test(sink: FindingSink) -> str:
    """Emit a Halmos ``check_*`` that solves for the input reaching *bug_condition*.

    Halmos treats the check's parameters as symbolic and returns a counterexample
    when ``assert(!bug_condition)`` can fail — that counterexample is the triggering
    calldata.
    """
    decls = ", ".join(f"{t} {n}" for t, n in sink.params)
    args = ", ".join(n for _, n in sink.params)
    check = f"check_reach_{_ident(sink.function)}"
    imp = (f'import {{{sink.contract}}} from "{sink.import_path}";'
           if sink.import_path else f"// import {{{sink.contract}}} from \"<path>\";")
    lines = [
        "// SPDX-License-Identifier: UNLICENSED",
        "pragma solidity ^0.8.0;",
        "",
        'import {Test} from "forge-std/Test.sol";',
        'import {SymTest} from "halmos-cheatcodes/SymTest.sol";',
        imp,
        "",
        f"contract {sink.contract}InputSynth is Test, SymTest {{",
        f"    {sink.contract} internal target;",
        "",
        "    function setUp() public {",
        f"        target = new {sink.contract}();",
        *(f"        {line}" for line in sink.setup),
        "    }",
        "",
        f"    // Solve for the input that reaches: {sink.bug_condition}",
        f"    function {check}({decls}) public {{",
        f"        target.{sink.function}({args});",
        "        // Halmos returns a counterexample = the triggering input.",
        f"        assert(!({sink.bug_condition}));",
        "    }",
        "}",
    ]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Counterexample parsing
# ---------------------------------------------------------------------------

_ASSIGN_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s*=\s*(0x[0-9a-fA-F]+|\d+|true|false)\s*$")


def parse_halmos_counterexample(text: str) -> dict[str, str]:
    """Parse the first ``Counterexample:`` block into ``{symbol: value}``.

    Halmos prints ``p_<name>_<type>_<id> = 0x…`` lines under a counterexample
    header; we take the first block up to a blank / section break.
    """
    lines = text.splitlines()
    start = next((i for i, ln in enumerate(lines) if "counterexample" in ln.lower()), None)
    if start is None:
        return {}
    out: dict[str, str] = {}
    for ln in lines[start + 1:]:
        if not ln.strip():
            break
        m = _ASSIGN_RE.match(ln)
        if m:
            out[m.group(1)] = m.group(2)
        elif not ln[0].isspace():
            break
    return out


def map_to_params(raw: dict[str, str], sink: FindingSink) -> dict[str, str]:
    """Map Halmos's symbol names back to the finding's parameter names.

    Halmos mangles ``amount`` to ``p_amount_uint256_00`` (and similar); a param is
    matched by case-insensitive substring, so the solved model reads in the sink's
    own vocabulary.
    """
    solved: dict[str, str] = {}
    for _, pname in sink.params:
        needle = pname.lower()
        for sym, val in raw.items():
            if needle in sym.lower():
                solved[pname] = val
                break
    return solved


def _halmos_status(text: str) -> str:
    low = text.lower()
    if "counterexample" in low or "[fail]" in low:
        return "solved"
    if "[pass]" in low or "no counterexample" in low or "0 failed" in low:
        return "proven-safe"
    return "error"


# ---------------------------------------------------------------------------
# PoC seeding (the p6 hand-off)
# ---------------------------------------------------------------------------


def seed_poc(sink: FindingSink, solved: SolvedInput) -> str:
    """Render a concrete Foundry PoC seeded with the solved input for p6.

    Uses the solved assignment for each param in order; a param Halmos didn't pin
    keeps a symbolic-default placeholder comment so the scaffold still compiles.
    """
    call_args = []
    for t, n in sink.params:
        val = solved.assignments.get(n)
        call_args.append(val if val is not None else _default_literal(t))
    args = ", ".join(call_args)
    lines = [
        "// SPDX-License-Identifier: UNLICENSED",
        "pragma solidity ^0.8.0;",
        "",
        'import {Test} from "forge-std/Test.sol";',
        (f'import {{{sink.contract}}} from "{sink.import_path}";'
         if sink.import_path else f"// import {{{sink.contract}}} from \"<path>\";"),
        "",
        f"contract {sink.contract}PoC is Test {{",
        f"    {sink.contract} internal target;",
        "",
        "    function setUp() public {",
        f"        target = new {sink.contract}();",
        *(f"        {line}" for line in sink.setup),
        "    }",
        "",
        "    // Solved by Halmos to reach the finding's bug condition:",
        *(f"    //   {n} = {solved.assignments[n]}" for _, n in sink.params if n in solved.assignments),
        "    function test_PoC() public {",
        f"        target.{sink.function}({args});",
        f'        assertTrue({sink.bug_condition}, "bug condition reproduced");',
        "    }",
        "}",
    ]
    return "\n".join(lines) + "\n"


def _default_literal(t: str) -> str:
    if t.startswith("uint") or t.startswith("int"):
        return "0"
    if t == "address":
        return "address(0)"
    if t == "bool":
        return "false"
    if t == "bytes32":
        return "bytes32(0)"
    return "0 /* TODO */"


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------


def synthesize(
    sink: FindingSink,
    *,
    workdir: str | Path | None = None,
    skip_tools: bool = False,
    timeout: int = 300,
) -> SynthResult:
    """Build the query test, run Halmos if present, and seed the p6 PoC.

    Degrades gracefully: with ``--skip-tools`` or Halmos absent, returns the query
    test and a ``skipped`` :class:`SolvedInput` (the test is still useful to run by
    hand); the finding stays a candidate, per the "couldn't build the PoC is
    *unproven*" contract.
    """
    test = build_query_test(sink)
    if skip_tools:
        return SynthResult(test, SolvedInput("skipped", skipped_reason="skipped (--skip-tools)"))
    if not which(_HALMOS):
        return SynthResult(test, SolvedInput("skipped", skipped_reason="halmos not on PATH"))

    # pragma: no cover — requires a Foundry project + halmos installed.
    out = Path(workdir) if workdir else Path.cwd()  # pragma: no cover
    save_raw(out, "PoCInputSynth.t.sol", test)  # pragma: no cover
    proc = run([_HALMOS, "--function", f"check_reach_{_ident(sink.function)}"],  # pragma: no cover
               cwd=out, timeout=timeout)
    text = (proc.stdout or "") + "\n" + (proc.stderr or "")  # pragma: no cover
    status = _halmos_status(text)  # pragma: no cover
    raw = parse_halmos_counterexample(text)  # pragma: no cover
    solved = SolvedInput(status, map_to_params(raw, sink))  # pragma: no cover
    poc = seed_poc(sink, solved) if solved.solved else ""  # pragma: no cover
    return SynthResult(test, solved, poc)  # pragma: no cover
