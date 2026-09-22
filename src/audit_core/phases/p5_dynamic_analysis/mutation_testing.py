"""Phase 5.10 — mutation testing.

Mutation testing measures *test-suite adequacy*: it seeds small faults
("mutants") into the contract source, runs the suite against each, and reports
which mutants **survive** — i.e. bugs the tests would not catch. A surviving
mutant is a concrete, localised test gap; the mutation score (killed / total
run) is a single adequacy number.

This pass is offline-first. It always produces the **mutation plan** — the set
of candidate mutants a proper engine would generate — by a light structural scan
of the in-scope Solidity, so an auditor sees exactly where the suite must have
assertions even with no tool installed. When a mutation engine (`vertigo-rs`,
`gambit`, or `universalmutator`) is on ``PATH`` and ``skip_tools`` is false, the
pass invokes it and folds any per-mutant verdicts it emits (via a
``mutation-verdicts.json`` interchange file in the output dir) into a real
mutation score.

On a Foundry target audit-core also drives the campaign **itself**: patch one
source line, run the target's suite, read the verdict off the exit code, restore.
That is what turns the plan into a measurement. Every engine path here hands the
auditor a plan and asks them to produce the verdicts by hand, so before this the
pass reported "N mutants enumerated, 0 executed" on every target it ran against
and adequacy was never measured. The campaign excludes audit-core's own
generated harnesses (p5 regression properties and p6 PoCs are *supposed* to
fail) and samples by default because each mutant costs a full test run. (#3348)

A mutant's verdict is the **delta against the baseline's own failing-test set**,
not the exit code: killed means the mutant added a failing test name the
unmutated tree did not have. The campaign used to require a baseline exit code
of 0, on the reasoning that against a red suite every mutant reads as killed.
That is true of exit-code scoring and false of set-difference scoring, and the
gate refused every target whose own suite carries known-red tests — an ERC-4337
EntryPoint whose 21-file audit suite records 43 confirmed protocol divergences
could never be scored at all, on a suite of 183 tests that was otherwise
perfectly able to distinguish a mutant. (#3769)

Mutation operators applied by the static planner:

- ``AOR``          arithmetic-operator replacement (``+``↔``-``, ``*``↔``/``)
- ``ROR``          relational-operator replacement (``>``↔``<``, ``==``↔``!=``…)
- ``BOR``          boundary shift on a relation (``>=``↔``>``, ``<``↔``<=``)
- ``LOR``          logical-operator replacement (``&&``↔``||``)
- ``guard-removal``  deletion of a ``require(...)`` / ``assert(...)`` guard
- ``literal-flip``   boolean-literal flip (``true``↔``false``)
- ``LVR``          literal-value replacement on a NUMERIC literal (``n``→``0``,
  ``0``→``1``)
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import re
import shutil
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path

from audit_core import runner
from audit_core.dyn_dedupe import dedupe_dynamic_results
from audit_core.models import (
    CampaignIntensity,
    DynamicAnalysisResults,
    FileMutationSummary,
    Mutant,
    MutationResults,
    MutationSurvivor,
    TruncatedFile,
)
from audit_core.phase_inputs import phase_output_dir
from audit_core.sol_scope import in_scope_sol_files, select_sol_sources

PHASE = "mutation-test"

# Engine binary → tool name, in preference order.
#
# Both vertigo probes report as `vertigo-rs`: the maintained RareSkills fork
# installs under upstream's own `eth-vertigo` dist name and keeps the `vertigo`
# console script, so the fork is normally reached through the plain `vertigo`
# binary and the `vertigo-rs` name only exists where someone has made a shim.
# Probing `vertigo-rs` alone found neither. The abandoned PyPI eth-vertigo also
# answers to `vertigo` and is indistinguishable by name, so the recorded engine
# label follows the install hint (the fork) rather than a version probe.
_ENGINES: tuple[tuple[str, str], ...] = (
    ("vertigo-rs", "vertigo-rs"),
    ("vertigo", "vertigo-rs"),
    ("gambit", "gambit"),
    ("mutate", "universalmutator"),
)

# Engine-appropriate campaign invocation: the subcommand to append after the
# *binary*. vertigo-rs takes a ``run`` subcommand; gambit takes ``mutate``;
# universalmutator's binary is already ``mutate`` and takes no subcommand.
# Invoking a binary with the wrong subcommand (e.g. the old
# ``universalmutator run`` — wrong name *and* wrong subcommand) never runs the
# campaign, so the in-process trigger was dead for gambit/universalmutator
# (issue #1826). Keyed by *tool name*, so both vertigo probes share one entry.
# Missing entries fall back to no subcommand.
_ENGINE_SUBCOMMANDS: dict[str, list[str]] = {
    "vertigo-rs": ["run"],
    "gambit": ["mutate"],
    "universalmutator": [],
}

_OPERATORS = ["AOR", "ROR", "BOR", "LOR", "guard-removal", "literal-flip", "LVR"]

# Per-file mutant cap so a large file cannot swamp the plan; the drop count is
# always reported (never a silent truncation).
_DEFAULT_MAX_PER_FILE = 40

# The TOTAL plan budget. The per-file cap was the only control, so the budget
# scaled WITH file count and the smallest target got the smallest sample: a
# one-file contract had 179 candidates truncated to 40 (78% dropped) while a
# 100-file target got a 4,000-mutant plan from the same default. The effective
# per-file cap is now `max(_DEFAULT_MAX_PER_FILE, budget // files)`, which
# leaves a large target exactly where it was and lifts a single-file target to
# the whole budget. (#3660)
_DEFAULT_TOTAL_BUDGET = 400

# ── Static mutation-plan generation ──────────────────────────────────────

# Arithmetic binary operators (spaced, to avoid ++, +=, //, /*, unary -).
_AOR = {"+": "-", "-": "+", "*": "/", "/": "*"}
_AOR_RE = re.compile(r"(?<=[\w\)\]])\s([+\-*/])\s(?=[\w\(])")

# Relational operators, longest first so >= is tried before >.
_ROR = [
    ("==", "!="),
    ("!=", "=="),
    (">=", "<="),
    ("<=", ">="),
    (">", "<"),
    ("<", ">"),
]

# Boundary shifts: move the comparison edge by one (off-by-one) while keeping
# the direction. `>= → >` / `< → <=` etc. are the highest-signal mutants inside
# require/assert guards, since they expose missing or weak boundary checks.
_BOR = {">": ">=", ">=": ">", "<": "<=", "<=": "<"}

_LOR = {"&&": "||", "||": "&&"}

_GUARD_RE = re.compile(r"^\s*(require|assert)\s*\(")
_BOOL_RE = re.compile(r"\b(true|false)\b")

# Numeric literals, for LVR. `literal-flip` only ever flipped `true`/`false`, so
# NO operator in the vocabulary could touch a numeric constant and a line like
# `uint256 private constant _percentBurnMultiplier = 1;` generated no mutant at
# all — a wrong constant was structurally unscoreable, on a plan the module
# docstring calls "the set of candidate mutants a proper engine would generate"
# while gambit (LVR) and universalmutator, two of the three engines this pass
# detects, both replace numeric literals. Boolean flips stay under
# `literal-flip`: the name means what it does, so numeric replacement is its own
# operator rather than a silent widening. (#3697)
#
# The lookarounds keep this to real literals: a digit run touching a word char
# on either side is part of an identifier or a type (`uint256`, `bytes32`, the
# `1F` of `0x1F`), and one touching a `.` is a fixed-point literal we do not
# mutate. `1_000_000` and `1e18` match whole, so the patch never splits them.
_NUM_RE = re.compile(r"(?<![\w.$])(\d[\d_]*(?:[eE]\d+)?)(?![\w.$])")

# Lines we never mutate: comments, pragmas, imports, blank.
_SKIP_LINE_RE = re.compile(r"^\s*(//|/\*|\*|pragma\b|import\b|@|$)")


def _snippet(line: str) -> str:
    return line.strip()[:160]


def _lvr_replacement(token: str) -> str:
    """The replacement for a numeric literal: ``0``, or ``1`` when it is already
    zero. One mutant per literal, deterministically, because each mutant costs a
    full ``forge test``; zeroing the constant is the single highest-signal choice
    (it is what "no test constrains this number" looks like)."""
    base = token.replace("_", "").lower().split("e")[0]
    return "1" if base.strip("0") == "" else "0"


def _strip_noncode(line: str) -> str:
    """Return *line* with string/char-literal contents and inline comments blanked
    to spaces, so operator matching never fires on text inside a comment or a
    string literal (issue #1826).

    Without this, ``x = a; // note - see`` yields a bogus AOR ``-`` mutant and
    ``"a > b && c"`` yields bogus ROR/LOR mutants — over-generation in the plan.
    A ``//`` or (single-line) ``/* … */`` outside a string starts a comment;
    string literals may use either quote and honour backslash escapes. String/
    char literals and ``/* … */`` comments are blanked *in place* (each char
    becomes a space, so their column positions are preserved), but a ``//`` line
    comment truncates the rest of the line — the tail is dropped rather than
    blanked, so length and columns are **not** preserved past a line comment.
    That is harmless: no caller maps offsets back, and operator matching only
    relies on the code preceding any line comment.
    """
    out: list[str] = []
    i, n = 0, len(line)
    quote: str | None = None
    while i < n:
        ch = line[i]
        if quote is not None:
            if ch == "\\" and i + 1 < n:  # escaped char inside the literal
                out.append("  ")
                i += 2
                continue
            out.append(" ")
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("\"", "'"):  # start of a string/char literal
            quote = ch
            out.append(" ")
            i += 1
            continue
        if ch == "/" and i + 1 < n and line[i + 1] == "/":  # line comment
            break
        if ch == "/" and i + 1 < n and line[i + 1] == "*":  # block comment
            end = line.find("*/", i + 2)
            if end == -1:
                break  # unterminated on this line — rest is comment
            out.append(" " * (end + 2 - i))
            i = end + 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _mutants_for_line(rel: str, lineno: int, line: str) -> list[Mutant]:
    """Every candidate mutant for one source line (deterministic order)."""
    out: list[Mutant] = []
    if _SKIP_LINE_RE.match(line):
        return out
    stripped_snip = _snippet(line)
    # Match operators only against real code: blank out string/char literals and
    # inline comments so a trailing `// a > b` or a `"x && y"` literal never
    # yields a bogus mutant (issue #1826). The displayed snippet stays the
    # original source line; guard detection stays on `line` (it is anchored at
    # the line start, and full-line comments are already dropped above).
    code = _strip_noncode(line)
    # `mapping(address => uint256) public balances;` has no comparison, but the
    # bare `code.find(">")` matched the `=>` arrow and emitted an ROR (and a
    # BOR) mutant on every mapping declaration — phantoms that evict real
    # mutants under the per-file cap. Blank the arrow tokens (length-preserving,
    # so the displayed snippet and columns are unaffected). (#2342)
    code = code.replace("=>", "  ").replace("->", "  ")

    # guard-removal: drop a whole require/assert guard. We do NOT return early:
    # the condition *inside* the guard must also be mutated. Relational and
    # boundary flips there (e.g. `>=` → `>`) are the highest-signal mutants —
    # they reveal missing or weak checks — so guard lines fall through to the
    # ROR/BOR/LOR/literal operators below.
    if _GUARD_RE.match(line):
        out.append(Mutant(
            file=rel, line=lineno, operator="guard-removal",
            original=stripped_snip, mutated="// <removed>",
            snippet=stripped_snip,
        ))

    # AOR: first spaced arithmetic operator on the line.
    m = _AOR_RE.search(code)
    if m:
        op = m.group(1)
        out.append(Mutant(
            file=rel, line=lineno, operator="AOR",
            original=op, mutated=_AOR[op], snippet=stripped_snip,
        ))

    # ROR + BOR: first relational operator on the line (longest first, so `>=`
    # is matched before `>`). Multi-char operators are handled first, so a `=`
    # inside `==`/`>=` is never mistaken for assignment. Both the relational
    # flip (ROR) and, where defined, the boundary shift (BOR) are emitted — this
    # runs inside require/assert guards too.
    for op, rep in _ROR:
        idx = code.find(op)
        if idx != -1:
            out.append(Mutant(
                file=rel, line=lineno, operator="ROR",
                original=op, mutated=rep, snippet=stripped_snip,
            ))
            bnd = _BOR.get(op)
            if bnd is not None:
                out.append(Mutant(
                    file=rel, line=lineno, operator="BOR",
                    original=op, mutated=bnd, snippet=stripped_snip,
                ))
            break

    # LOR: first logical operator.
    for op, rep in _LOR.items():
        if op in code:
            out.append(Mutant(
                file=rel, line=lineno, operator="LOR",
                original=op, mutated=rep, snippet=stripped_snip,
            ))
            break

    # literal-flip: first boolean literal.
    bm = _BOOL_RE.search(code)
    if bm:
        lit = bm.group(1)
        out.append(Mutant(
            file=rel, line=lineno, operator="literal-flip",
            original=lit, mutated="false" if lit == "true" else "true",
            snippet=stripped_snip,
        ))

    # LVR: first numeric literal that `applied_mutant` can patch FAITHFULLY.
    # That qualifier is the whole of the loop. The campaign patches a mutant
    # with `line.replace(original, mutated, 1)`, i.e. the first occurrence of
    # the token text anywhere in the raw line, so a literal whose digits also
    # occur earlier — `uint256 x = 256;`, or a `7` inside a string literal that
    # `_strip_noncode` blanked out of `code` but not out of the file — would be
    # patched in the WRONG span, and the resulting compile error would score as
    # a killed mutant. `code` is column-preserving, so an unambiguous literal is
    # exactly one whose match offset equals its first offset in the raw line;
    # anything else is skipped rather than mutated wrongly. (#3697)
    for nm in _NUM_RE.finditer(code):
        tok = nm.group(1)
        if line.find(tok) != nm.start():
            continue
        out.append(Mutant(
            file=rel, line=lineno, operator="LVR",
            original=tok, mutated=_lvr_replacement(tok), snippet=stripped_snip,
        ))
        break

    return out


def _in_scope_sol_files(repo: Path, scope: dict | None) -> list[str]:
    """In-scope ``.sol`` files, relative to *repo*. See :mod:`audit_core.sol_scope`.

    The exclusion list used to be matched as an unanchored, case-sensitive
    substring of the whole path, so ``src/latest/…``, ``src/mylib/…`` and
    ``src/protest/…`` were silently dropped while ``src/Mocks/…`` was kept.
    (#2318)
    """
    return in_scope_sol_files(repo, scope)


_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)


def _blank_block_comments(text: str) -> str:
    """Blank ``/* … */`` spans to spaces, preserving newlines and length. (#2319)

    Line numbers and columns survive, so a mutant's reported ``line`` still
    points at the real source line. Only *complete* blocks are blanked; a
    single-line ``/* … */`` is handled by :func:`_strip_noncode` as before.
    """
    def _blank(m: re.Match[str]) -> str:
        return "".join("\n" if c == "\n" else " " for c in m.group(0))

    return _BLOCK_COMMENT_RE.sub(_blank, text)


def _generate_plan(
    repo: Path, sol_files: list[str], max_per_file: int | None,
    total_budget: int = _DEFAULT_TOTAL_BUDGET,
) -> tuple[list[Mutant], list[TruncatedFile]]:
    """Generate candidate mutants for every in-scope file, capped per file.

    ``max_per_file=None`` means "no explicit cap": derive one from the total
    budget so the per-file default does not make a single-file target the
    worst-served case. An explicit cap always wins -- a caller that asked for 3
    gets 3.
    """
    if max_per_file is None:
        max_per_file = (
            max(_DEFAULT_MAX_PER_FILE, total_budget // len(sol_files))
            if sol_files and total_budget > 0 else _DEFAULT_MAX_PER_FILE
        )
    mutants: list[Mutant] = []
    truncated: list[TruncatedFile] = []
    counter = 0
    for rel in sol_files:
        try:
            text = (repo / rel).read_text(errors="replace")
        except OSError:
            continue
        file_mutants: list[Mutant] = []
        # `_strip_noncode` is single-line and `_SKIP_LINE_RE` only skips lines
        # that *start* with a comment marker, so the body lines of a multi-line
        # `/* … */` block were mutated as if they were code — including
        # guard-removal on a `require(` that does not exist in the compiled
        # contract. Because `_generate_plan` truncates to the FIRST
        # `max_per_file` mutants in line order, phantoms near the top of a file
        # evicted real mutants from the plan. Blank block comments across the
        # whole file first, length-preservingly so line numbers still line up.
        # (#2319)
        for lineno, line in enumerate(_blank_block_comments(text).splitlines(), 1):
            file_mutants.extend(_mutants_for_line(rel, lineno, line))
        generated = len(file_mutants)
        if generated > max_per_file:
            truncated.append(TruncatedFile(
                file=rel, generated=generated, dropped=generated - max_per_file,
            ))
            file_mutants = file_mutants[:max_per_file]
        for mut in file_mutants:
            counter += 1
            mut.id = f"M{counter:04d}"
            mutants.append(mut)
    return mutants, truncated


# ── Engine detection & verdict folding ───────────────────────────────────


def _detect_engine() -> tuple[str, str, bool]:
    """Return (engine-name, binary, available) for the first engine on PATH.

    The *name* is the human-facing engine label (used in notes and the artefact);
    the *binary* is the actual executable to invoke. They differ for
    universalmutator, whose binary is ``mutate`` — invoking it by name would run a
    non-existent ``universalmutator`` command (issue #1826).
    """
    for binary, name in _ENGINES:
        if runner.which(binary):
            return name, binary, True
    return "", "", False


def _load_verdicts(output_dir: Path | None) -> dict[str, str]:
    """Load a ``mutation-verdicts.json`` interchange file, if present.

    Shape: ``[{"id" | ("file"+"line"+"operator"),
    "status": killed|survived|timeout|uncovered}]``. Keyed for lookup by mutant
    id and by ``file:line:operator`` so an engine adapter can address each
    mutant *uniquely*. A bare ``file:line`` is deliberately **not** a scoring
    key: several mutants share one line (e.g. ROR + BOR on a single relation, or
    guard-removal + ROR + BOR on ``require(a >= b)``), so a line-only verdict
    would fold onto every mutant there and corrupt the killed/survived tally
    (issue #1133). Location entries must carry their ``operator`` to be scored.
    """
    if output_dir is None:
        return {}
    vpath = phase_output_dir(output_dir, "p5_dynamic_analysis") / "mutation-verdicts.json"
    if not vpath.is_file():
        return {}
    try:
        raw = json.loads(vpath.read_text(errors="replace"))
    except (json.JSONDecodeError, ValueError, OSError):
        return {}
    entries = raw.get("verdicts") if isinstance(raw, dict) else raw
    verdicts: dict[str, str] = {}
    for e in entries or []:
        if not isinstance(e, dict):
            continue
        status = e.get("status")
        if status not in ("killed", "survived", "timeout", "uncovered"):
            continue
        if e.get("id"):
            verdicts[str(e["id"])] = status
        if e.get("file") and e.get("line") is not None and e.get("operator"):
            verdicts[f"{e['file']}:{e['line']}:{e['operator']}"] = status
    return verdicts


def _apply_verdicts(mutants: list[Mutant], verdicts: dict[str, str]) -> int:
    """Stamp each mutant with its verdict, addressed per-mutant by ``id`` or by
    ``file:line:operator``. Each mutant is scored independently — line-only
    folding is intentionally unsupported, since it would collapse every mutant
    on a line to a single status (issue #1133). Returns the number of mutants
    that received a verdict."""
    applied = 0
    for mut in mutants:
        status = verdicts.get(mut.id) or verdicts.get(
            f"{mut.file}:{mut.line}:{mut.operator}"
        )
        if status:
            mut.status = status
            applied += 1
    return applied


def _summarise(mutants: list[Mutant]) -> tuple[dict[str, int], list[FileMutationSummary]]:
    """Aggregate verdict counts and a per-file (mutants, survived) breakdown."""
    counts = {"killed": 0, "survived": 0, "timeout": 0, "uncovered": 0}
    by_file: dict[str, list[int]] = {}
    for mut in mutants:
        if mut.status in counts:
            counts[mut.status] += 1
        agg = by_file.setdefault(mut.file, [0, 0])
        agg[0] += 1
        if mut.status == "survived":
            agg[1] += 1
    summaries = [
        FileMutationSummary(file=f, mutants=c[0], survived=c[1])
        for f, c in sorted(by_file.items())
    ]
    return counts, summaries


#: How many mutants a Foundry campaign executes by default. Each one is a full
#: `forge test`, so 1,254 mutants (the count on one real target) is hours. The
#: default samples; ``max_mutants=0`` runs the census.
DEFAULT_MAX_MUTANTS = 100

#: FLOOR for one campaign `forge test`, seconds. A mutant can turn a bounded
#: loop unbounded, so a mutant that hangs is a *timeout* verdict rather than a
#: stuck campaign — but "hung" is only meaningful RELATIVE to how long the
#: unmutated suite takes, which is why this is now a floor and not the ceiling
#: itself. See :func:`run_timeout`. (#3880)
_FORGE_TEST_TIMEOUT = 180

#: The whole campaign's wall-clock ceiling.
_CAMPAIGN_TIMEOUT = 3600

#: How many times the BASELINE's measured duration a mutant may take before it
#: is called hung. A mutant runs the same tests as the baseline, so a healthy
#: one lands within a small multiple of it; three leaves room for the slower
#: paths a mutation opens without admitting an unbounded loop.
_MUTANT_TIMEOUT_FACTOR = 3

#: The largest share of the campaign's wall-clock budget any ONE `forge test`
#: may consume. The per-mutant deadline is checked BEFORE a run starts, so the
#: campaign can overrun `_CAMPAIGN_TIMEOUT` by at most one run's ceiling; at a
#: half share that overrun is bounded and a slow baseline still leaves budget
#: for mutants to be scored at all.
_RUN_BUDGET_SHARE = 0.5

#: Operator override for the per-run ceiling, in seconds, when the derived one
#: is still wrong for the tree in front of them. ``0``/unparseable means "use
#: the derived value", never "no ceiling".
TEST_TIMEOUT_VAR = "AUDIT_CORE_FORGE_TEST_TIMEOUT"

#: `forge config --json` reads the merged configuration and runs nothing, so it
#: is fast; this only exists so a wedged forge cannot stall the campaign before
#: it starts.
_CONFIG_TIMEOUT = 60

#: Settings that decide how HARD the suite is run, i.e. what a mutation score is
#: a score *of*. `FOUNDRY_PROFILE` is on the child-environment allowlist
#: unconditionally; the rest reach the child only when an operator widens it
#: with `AUDIT_CORE_ENV_PASSTHROUGH` / `AUDIT_CORE_ENV_INHERIT`, which is
#: exactly what an operator does to get a large suite under a ceiling. (#3880)
_INTENSITY_ENV: tuple[str, ...] = (
    "FOUNDRY_PROFILE",
    "FOUNDRY_FUZZ_RUNS",
    "FOUNDRY_FUZZ_MAX_TEST_REJECTS",
    "FOUNDRY_INVARIANT_RUNS",
    "FOUNDRY_INVARIANT_DEPTH",
    "FOUNDRY_INVARIANT_FAIL_ON_REVERT",
    "FOUNDRY_INVARIANT_SHRINK_RUN_LIMIT",
)

#: Intensity-shaped variables audit-core sets ITSELF (see `_campaign_env`).
#: They make one run comparable with the next rather than changing the suite's
#: power, so reporting them as operator overrides would cry wolf on every run.
_AUDIT_CORE_SET_ENV = frozenset({
    "FOUNDRY_INVARIANT_FAILURE_PERSIST_DIR",
    "FOUNDRY_FUZZ_SEED",
})

#: How many baseline-failing test names the campaign note quotes. The whole set
#: can be dozens (43 on the ERC-4337 EntryPoint), and `notes` is read inline.
_BASELINE_FAILURE_SAMPLE = 3

#: Scratch the campaign owns, inside the repo so a sandboxed child can write it,
#: removed when the campaign ends.
_CAMPAIGN_CACHE_DIRNAME = ".audit-core-mutation-cache"

#: One seed for every run in a campaign. Nothing here is about finding bugs by
#: fuzzing — the campaign asks whether the suite tells the mutant apart from the
#: original — so a per-run random seed is pure noise in the comparison, and a
#: fuzz test that flips on it reads as a kill the mutation did not earn.
_CAMPAIGN_FUZZ_SEED = "0x3769"


def _campaign_env(persist_dir: Path) -> dict[str, str]:
    """Environment that makes one `forge test` run comparable with the next.

    Two sources of difference that are not the mutation:

    * **Forge persists invariant counterexamples** (`cache/invariant/failures`)
      and replays them on the next run. Left alone, a counterexample a mutant
      exposes is replayed against every LATER mutant, so one real kill cascades
      into a run of kills nothing earned. Each mutant gets its own copy of the
      baseline's persisted failures instead: the baseline's known failures still
      replay deterministically, and a mutant's discovery dies with it. The
      target's own `cache/invariant/failures` is left untouched — it is the
      auditor's reproduction data, not ours to delete.
    * **A random fuzz seed per run.** See `_CAMPAIGN_FUZZ_SEED`.

    Both are honoured by forge's config-through-environment (verified against
    forge 1.7.1 with `forge config`); an older forge that ignores them is no
    worse off than before. (#3769)
    """
    return {
        "FOUNDRY_INVARIANT_FAILURE_PERSIST_DIR": str(persist_dir),
        "FOUNDRY_FUZZ_SEED": _CAMPAIGN_FUZZ_SEED,
    }


def _timeout_override() -> int:
    """The operator's per-run ceiling, or 0 for "derive it". (#3880)"""
    try:
        value = int(os.environ.get(TEST_TIMEOUT_VAR, "") or 0)
    except ValueError:
        return 0
    return value if value > 0 else 0


def run_timeout(baseline_seconds: float | None = None) -> int:
    """Ceiling for one campaign `forge test`, in seconds. (#3880)

    A fixed 180s served as both the hang detector AND the ceiling, and those are
    different jobs. The baseline run has no mutation applied, so it cannot be
    hung by one: capping it at the hang detector's threshold turns "this suite
    is large" into "the baseline is not usable", and the whole pass then reports
    ``status: planned`` / ``mutationScore: null`` for a suite that is perfectly
    healthy. Observed on a 198-test Phase-5 baseline, which needs more than 180s
    at the intensity the project configures. The operator's workaround — drive
    the campaign at a reduced intensity through the environment — makes it score
    again, at settings the project does not ship, which is the SECOND half of
    the same defect (see :func:`campaign_intensity`).

    So the budget guard is the campaign's, not the run's: *baseline_seconds*
    ``None`` (the baseline) gets the whole per-run budget, and a mutant gets a
    multiple of what the baseline actually took — a real hang detector, because
    it is calibrated against the same tests taking a known time — clamped into
    ``[_FORGE_TEST_TIMEOUT, budget]``. ``_CAMPAIGN_TIMEOUT`` still stops the
    campaign either way, so nothing here makes a run unbounded.
    """
    override = _timeout_override()
    if override:
        return override
    budget = max(_FORGE_TEST_TIMEOUT, int(_CAMPAIGN_TIMEOUT * _RUN_BUDGET_SHARE))
    if baseline_seconds is None:
        return budget
    derived = math.ceil(max(0.0, baseline_seconds) * _MUTANT_TIMEOUT_FACTOR)
    return max(_FORGE_TEST_TIMEOUT, min(derived, budget))


def campaign_intensity(repo: Path, env: dict[str, str]) -> CampaignIntensity:
    """What `forge test` will actually run at, in *repo* under *env*. (#3880)

    Read back from ``forge config --json`` rather than parsed out of
    ``foundry.toml``, because the file is not the whole answer: forge merges the
    profile, the environment and its own defaults, and the environment is the
    part that moves. Run with the campaign's own *env* through the same
    :func:`runner.child_env` allowlist the campaign's ``forge test`` goes
    through, so what is recorded is what was used and not what a second code
    path believes was used.

    Never raises and never refuses: an unreadable intensity is a caveat carried
    in ``reason``, because the score is still worth having with a note that its
    conditions are unknown, and losing the whole campaign to a `forge config`
    hiccup would be a far worse trade.
    """
    effective = runner.child_env(env)
    overrides = sorted(
        name for name in _INTENSITY_ENV
        if name in effective and name not in _AUDIT_CORE_SET_ENV
    )
    proc = runner.run(
        ["forge", "config", "--json"], cwd=repo, timeout=_CONFIG_TIMEOUT, env=env,
    )
    skip = runner.result_skip_reason(proc)
    if skip:
        return CampaignIntensity(
            envOverrides=overrides, reason=f"`forge config --json` {skip}")
    try:
        cfg = json.loads(getattr(proc, "stdout", "") or "")
    except (ValueError, TypeError):
        return CampaignIntensity(
            envOverrides=overrides,
            reason="`forge config --json` output could not be parsed")
    if not isinstance(cfg, dict):
        return CampaignIntensity(
            envOverrides=overrides,
            reason="`forge config --json` did not return an object")
    raw_fuzz, raw_inv = cfg.get("fuzz"), cfg.get("invariant")
    fuzz: dict = raw_fuzz if isinstance(raw_fuzz, dict) else {}
    invariant: dict = raw_inv if isinstance(raw_inv, dict) else {}

    def _int(value: object) -> int | None:
        return value if isinstance(value, int) and not isinstance(value, bool) else None

    return CampaignIntensity(
        source="forge config --json",
        profile=effective.get("FOUNDRY_PROFILE", "") or "default",
        fuzzRuns=_int(fuzz.get("runs")),
        invariantRuns=_int(invariant.get("runs")),
        invariantDepth=_int(invariant.get("depth")),
        envOverrides=overrides,
    )


def intensity_note(intensity: CampaignIntensity | None) -> str:
    """The clause that makes a score interpretable. (#3880)

    Always states the settings the run used, because "62.5%" and "37.5%" from
    the same tree and the same plan differ only in how hard the suite was
    driven. When the environment overrode the project's configuration it says
    so in the terms a reader needs: the survivors are a LOWER bound, and the
    kills were earned against a weaker suite than the project ships.
    """
    if intensity is None:
        return ""
    if not intensity.source:
        return (
            "; the fuzz/invariant intensity this was measured at could NOT be "
            f"read ({intensity.reason or 'no reason recorded'}), so the score "
            f"cannot be compared with another run's"
        )
    parts = []
    if intensity.fuzzRuns is not None:
        parts.append(f"fuzz {intensity.fuzzRuns} run(s)")
    if intensity.invariantRuns is not None or intensity.invariantDepth is not None:
        parts.append(
            f"invariant {intensity.invariantRuns}x{intensity.invariantDepth}")
    measured = ", ".join(parts) or "settings forge did not report"
    note = f"; measured at {measured} (profile `{intensity.profile}`)"
    if intensity.envOverrides:
        note += (
            f". Those settings were imposed from the ENVIRONMENT "
            f"({', '.join(intensity.envOverrides)}), not by the project, so "
            f"this score is not the one the project's own configuration would "
            f"produce: a mutant that survived here may well be killed at the "
            f"configured intensity, making every SURVIVOR a lower bound and "
            f"every kill one earned against a weaker suite"
        )
    return note


#: Header text marking a `.sol` under the test root as audit-core's OWN output
#: rather than the target's. The first is what the p5/p6 generators actually
#: write (`invariant_suite`, `certora_spec`, `harness_shim`, the p6 PoC
#: templates); the second is the banner an auditor puts on a harness they hand-
#: wrote for the engagement.
_AUDIT_CORE_TEST_MARKERS = ("Generated by audit-core", "AUDIT INFRASTRUCTURE")

#: How much of a file's head is searched for one of those markers. They live in
#: the licence/provenance header, and scanning the whole file would let a
#: target's own test disqualify itself by merely *mentioning* audit-core.
_MARKER_HEAD_BYTES = 4096


def _is_audit_core_test(path: Path, test_root: Path) -> bool:
    """Whether *path* under *test_root* is audit-core's own test output.

    Two signals, because neither alone covers what a real engagement tree holds:

    * **The directory name.** ``test/<AUDIT_CORE_TEST_SUBDIR>/`` is where
      :func:`runner.audit_core_test_dir` writes, but a run accumulates SIBLINGS
      of it — a second generation pass lands in ``test/audit-core-generated/``,
      and every one of those files is audit-core's too. Hence the ``audit-core``
      *prefix* rather than the one literal segment.
    * **The header marker.** A hand-authored harness for the engagement can sit
      anywhere (``test/p5-fork/``), and no directory rule will ever enumerate
      those names. What it does carry is the banner.

    Getting this wrong in the permissive direction is the expensive one: a file
    misread as the target's makes :func:`target_has_own_foundry_tests` claim a
    suite the project does not have, and the campaign is then scored against a
    baseline the exclusion has gutted. (#3781)
    """
    try:
        rel = path.relative_to(test_root)
    except ValueError:  # pragma: no cover - callers pass paths under the root
        return False
    for part in rel.parts[:-1]:
        if part == runner.AUDIT_CORE_TEST_SUBDIR or part.startswith(
                f"{runner.AUDIT_CORE_TEST_SUBDIR}-"):
            return True
    try:
        with path.open("r", errors="replace") as fh:
            head = fh.read(_MARKER_HEAD_BYTES)
    except OSError:
        return False
    return any(marker in head for marker in _AUDIT_CORE_TEST_MARKERS)


def _audit_core_test_dirs(test_root: Path) -> list[str]:
    """Names of the directories under *test_root* that are wholly audit-core's.

    Only whole directories, because ``--no-match-path`` is the only lever forge
    gives us and a directory holding both a generated harness and a target test
    cannot be excluded without taking the target test with it. In that case the
    generated file stays in the baseline, which is the conservative side: it is
    a known-red test the per-mutant failure-set subtraction already handles.
    """
    dirs: list[str] = []
    for child in sorted(test_root.iterdir()):
        if not child.is_dir():
            continue
        sols = list(child.rglob("*.sol"))
        if sols and all(_is_audit_core_test(p, test_root) for p in sols):
            dirs.append(child.name)
    return dirs


def target_has_own_foundry_tests(repo: Path) -> bool:
    """Whether *repo* carries a Foundry test of its OWN.

    Any ``.sol`` under the profile's test root that :func:`_is_audit_core_test`
    does not claim counts. That is deliberately generous — a bare fixture or
    mock with no ``test`` function counts too — because the generous answer
    keeps :func:`_forge_test_cmd` on the exclusion it has always used, and the
    baseline's own 0-test gate still catches a tree whose only non-generated
    files turn out to collect nothing.
    """
    test_root = runner.foundry_test_dir(repo)
    if not test_root.is_dir():
        return False
    return any(
        not _is_audit_core_test(path, test_root)
        for path in test_root.rglob("*.sol")
    )


def _forge_test_cmd(repo: Path) -> list[str]:
    """`forge test`, with audit-core's own generated harnesses excluded.

    p5 deliberately emits regression properties that FAIL on the audited commit
    — they are the gate a fix branch has to pass — and p6 emits PoCs that assert
    an exploit reproduces. Both are *supposed* to be red, so leaving them in the
    baseline makes the suite permanently non-green and the campaign can never
    run. The mutation score is about the TARGET's suite, so score against that.
    (#3348)

    The exclusion is applied only when it leaves something to run. On a target
    staged with no test suite of its own — verified sources pulled from an
    explorer, where ``test/audit-core/`` IS the whole suite — excluding it left
    forge matching zero files, the baseline reported "0 tests executed", and the
    campaign refused outright: 828 mutants planned, none run, adequacy
    unmeasured. Scoring against the generated harnesses is strictly better than
    not scoring at all, and needs nothing new to be safe, because those
    harnesses are exactly the known-red baseline that :func:`failing_test_names`
    already subtracts per mutant (#3769) — a property that is red before the
    mutation is red after it too, and only a NEW failure kills. (#3778)

    The glob is built from the directories that are ACTUALLY audit-core's, not
    from the one literal ``audit-core`` segment. A tree carrying a second
    generated dir (``test/audit-core-generated/``) was scored with only
    ``*/audit-core/*`` excluded, so the older, weaker harness stayed in and
    counted as the target's own suite while the larger hand-curated one was
    dropped: 49 tests in the baseline where the tree collects 193. Forge's
    globset takes brace alternation, verified against forge 1.7.1. (#3781)
    """
    cmd = ["forge", "test"]
    if not target_has_own_foundry_tests(repo):
        return cmd
    names = _audit_core_test_dirs(runner.foundry_test_dir(repo))
    if not names:
        return cmd
    glob = names[0] if len(names) == 1 else "{" + ",".join(names) + "}"
    return cmd + ["--no-match-path", f"*/{glob}/*"]


#: Foundry's per-suite header, one per test contract that actually ran.
_RAN_TESTS_RE = re.compile(r"^Ran (\d+) tests? for ", re.M)

#: Foundry's closing roll-up, e.g. `(60 total tests)`.
_TOTAL_TESTS_RE = re.compile(r"\((\d+) total tests?\)")

#: What forge says when the filter selected nothing at all.
_NO_TESTS_RE = re.compile(r"No tests? (?:match|to run|found)", re.I)

#: The suite a following result line belongs to, from either forge's per-suite
#: header (`Ran 12 tests for test/A.t.sol:ATest`) or its closing failure
#: roll-up (`Encountered 8 failing tests in test/A.t.sol:ATest`).
_SUITE_CONTEXT_RE = re.compile(
    r"^(?:Ran \d+ tests? for|Encountered \d+ failing tests? in)\s+(\S+)", re.M)

#: The head of a failure report. Both `[FAIL:` (forge 1.x) and `[FAIL. Reason:`
#: (0.2.x) are accepted.
_FAIL_HEAD_RE = re.compile(r"^\s*\[FAIL[.:]")

#: A unit/fuzz failure, whose test name is on the same line as the reason. The
#: reason is matched GREEDILY up to the last `]`, because a fuzz counterexample
#: embeds its own brackets (`[FAIL: ...; args=[1234]] testFuzz_x(uint256)`) and
#: a non-greedy `[^\]]*` stops at the first one and drops the test.
_FAIL_LINE_RE = re.compile(
    r"^\s*\[FAIL[.:].*\]\s+([A-Za-z_$][\w$]*\([^)]*\))")

#: An INVARIANT failure names its test several lines below the reason, after the
#: shrunk call sequence:
#:
#:     [FAIL: the deposit row stays empty: 1784 != 0]
#:             [Sequence] (original: 11, shrunk: 1)
#:                     sender=0x43370... calldata=depositTo(...) args=[...]
#:      invariant_INV111_zeroAddressDepositRowIsEmpty() (runs: 3, calls: 192...)
#:
#: A same-line-only parser silently drops every invariant failure, and a mutant
#: killed ONLY by an invariant would then be scored as a survivor. (#3769)
_FAIL_CONTINUATION_RE = re.compile(
    r"^\s*([A-Za-z_$][\w$]*\([^)]*\))\s+\((?:runs|gas|calls)\b")

#: The same-line form again, but for the case where the REASON carries a literal
#: newline, so the `]` that closes it and the test name it precedes land several
#: lines below the `[FAIL:` that opened it:
#:
#:     [FAIL: vm.createSelectFork: ... HTTP error 400 with body: {...}
#:
#:     HTTP diagnostics:
#:     cf-ray: a3171f72cfb7b4c5-TXL
#:     server: cloudflare] setUp() (gas: 0)
#:
#: `_FAIL_LINE_RE` needs the whole `[FAIL: …] name()` on one line and never
#: fires; `_FAIL_CONTINUATION_RE` needs the name to START its line and does not
#: fire either, because `server: cloudflare] ` precedes it. So the failure was
#: dropped in silence — and on a target where EVERY failure has this shape (an
#: RPC provider rejecting every `createSelectFork` in `setUp`) the baseline
#: failure set came back empty, `_baseline_suite_state` read that as a build
#: failure, and the campaign refused with 35 real named failing tests on screen.
#: The leading `.*` is greedy so it takes the LAST `]` on the line, matching
#: `_FAIL_LINE_RE`'s reason for being greedy: a fuzz counterexample embeds its
#: own brackets. The `(runs|gas|calls)` / end-of-line tail is what keeps this
#: from matching an arbitrary trace or log line inside the pending block. (#3812)
_FAIL_TAIL_RE = re.compile(
    r".*\]\s+([A-Za-z_$][\w$]*\([^)]*\))(?:\s+\((?:runs|gas|calls)\b|\s*$)")

#: Lines that end a failure block whose test was never named. Without them
#: `pending` stayed True until the next suite header, so a dropped failure could
#: still claim an unrelated later line. (#3812)
_FAIL_PENDING_END_RE = re.compile(
    r"^\s*(?:Suite result:|Failing tests:|Encountered a total of|Ran \d+ test)")

#: How many lines after a `[FAIL:` head may still name its test. Foundry's own
#: worst case is the invariant shrink block; an unbounded window would let a
#: never-closed failure reason attribute a name from far downstream. (#3812)
_FAIL_PENDING_MAX_LINES = 60


def failing_test_names(output: str) -> set[str]:
    """The set of tests `forge test` reported as FAILING, suite-qualified.

    Qualified with the owning suite (`test/A.t.sol:ATest::test_x()`) for two
    reasons: forge prints each failure twice (once under its suite, once in the
    closing `Failing tests:` roll-up) and the qualification makes those the same
    element rather than two, and two suites may hold a test of the same name,
    which unqualified would let a failure in one mask a NEW failure in the
    other and score a killed mutant as survived.

    This is the campaign's whole signal: the baseline set is subtracted from
    each mutant's set, so a target whose own suite is legitimately red is scored
    on what the mutation ADDED. (#3769)
    """
    text = output or ""
    if not text.strip():
        return set()
    names: set[str] = set()
    suite = ""
    # Lines of budget left in which the open failure block may still name its
    # test; 0 means no block is open. See `_FAIL_CONTINUATION_RE` (the invariant
    # shrink block) and `_FAIL_TAIL_RE` (a reason carrying a literal newline).
    pending = 0
    for line in text.splitlines():
        context = _SUITE_CONTEXT_RE.match(line)
        if context:
            suite, pending = context.group(1), 0
            continue
        named = _FAIL_LINE_RE.match(line)
        if named:
            names.add(f"{suite}::{named.group(1)}" if suite else named.group(1))
            pending = 0
            continue
        if _FAIL_HEAD_RE.match(line):
            pending = _FAIL_PENDING_MAX_LINES
            continue
        if pending:
            if _FAIL_PENDING_END_RE.match(line):
                pending = 0
                continue
            cont = _FAIL_CONTINUATION_RE.match(line) or _FAIL_TAIL_RE.match(line)
            if cont:
                names.add(f"{suite}::{cont.group(1)}" if suite else cont.group(1))
                pending = 0
                continue
            pending -= 1
    return names


def executed_test_count(output: str) -> int | None:
    """How many tests a `forge test` run actually executed.

    ``None`` means *unreadable*, which is not the same as zero: forge's summary
    wording moves between releases, and refusing to score because this parser
    did not recognise the output would turn a cosmetic change upstream into a
    dead phase. Zero is only ever returned when forge said so. (#3530)
    """
    text = output or ""
    if not text.strip():
        return None
    per_suite = [int(n) for n in _RAN_TESTS_RE.findall(text)]
    if per_suite:
        return sum(per_suite)
    total = _TOTAL_TESTS_RE.search(text)
    if total:
        return int(total.group(1))
    if _NO_TESTS_RE.search(text):
        return 0
    return None


def _baseline_suite_state(
    repo: Path, persist_dir: Path | None = None,
) -> tuple[bool, str, int | None, frozenset[str], float]:
    """The unmutated tree's own result: usable, why not, tests run, failing, secs.

    A red suite is NOT a refusal. Whether a mutant is detectable is a question
    about the *difference* its mutation makes, and a suite carrying known
    failures still answers it: the baseline failure set is subtracted from each
    mutant's, so only a NEW failure counts as a kill. Refusing on a non-zero
    exit code (which is what this did) meant a target whose own suite records
    confirmed protocol divergences — 43 of 183 on the ERC-4337 EntryPoint —
    could never be scored, and the plan shipped with `mutationScore: null` on
    every run. (#3769)

    Two things still are refusals, because neither leaves anything to diff:

    - **A suite that executed nothing.** Every run "passes", every mutant is
      recorded as surviving, and the campaign reports a **0% kill rate** — the
      single most alarming number a mutation report can carry, so it gets
      believed and investigated as a coverage catastrophe rather than as the
      broken invocation it is. A hand-run campaign hit exactly this: an anchored
      ``--match-test '^(name)$'`` matched nothing (forge matches the *signature*,
      ``name()``), 80/80 mutants "survived", and asserting a non-zero baseline
      count turned that 0% into a real 55%. (#3530) This gate also catches the
      cause recorded in ``sol_scope.py``, where 81% of the plan landed in an
      uncompiled scratch tree and the reported ``mutationScore: 0.0`` stood
      against a real 49%.
    - **A non-zero exit with no readable failing test.** That is a build failure
      or an output format this parser does not know, not a red suite. Every
      mutant would fail the same way for the same reason, and each would be
      scored killed for the compiler's work.

    The run is TIMED, and the elapsed seconds are returned, because a mutant's
    own ceiling is derived from it: "this mutant is hung" only means anything
    next to how long the same tests take unmutated. (#3880)
    """
    started = time.monotonic()
    proc = runner.run(
        _forge_test_cmd(repo), cwd=repo, timeout=run_timeout(),
        env=_campaign_env(persist_dir) if persist_dir else None,
    )
    elapsed = time.monotonic() - started
    rc = getattr(proc, "returncode", 1)
    out = (getattr(proc, "stdout", "") or "") + (getattr(proc, "stderr", "") or "")
    tests = executed_test_count(out)
    failing = frozenset(failing_test_names(out))
    skipped = runner.result_skip_reason(proc)
    if skipped:
        return False, skipped, tests, frozenset(), elapsed
    if tests == 0:
        return False, (
            "the baseline `forge test` run executed 0 tests, so "
            "every mutant would 'pass' and be scored as surviving. A 0% kill "
            "rate from a run with no tests is a broken invocation, not a "
            "coverage result. Check the test filter (forge matches the test "
            "SIGNATURE, `name()`, so an anchored `--match-test '^name$'` "
            "matches nothing) and that the tests compile in this tree"
        ), 0, frozenset(), elapsed
    if rc != 0 and not failing:
        return False, (
            f"`forge test` exited {rc} and NOT ONE failing test name could be "
            f"read from its output, so there is no baseline failure set to "
            f"score a mutant's failures against. That is a build failure (or an "
            f"unrecognised forge output format), not a red suite: every mutant "
            f"would fail the same way and read as killed for the compiler's "
            f"work"
        ), tests, frozenset(), elapsed
    return True, "", tests, failing, elapsed


def _is_compiled(repo: Path, rel: str, roots: tuple[Path, ...]) -> bool:
    """Whether *rel* is inside one of the roots ``forge build`` compiles.

    ``runner.foundry_source_roots`` answers the same question for import
    resolution (#3737); the campaign needs it because a mutation outside the
    build is invisible to every test. (#3778)
    """
    try:
        path = (repo / rel).resolve()
    except OSError:
        return False
    for root in roots:
        try:
            path.relative_to(root.resolve())
        except (ValueError, OSError):
            continue
        return True
    return False


def _scope_needles_for(repo: Path, root: Path) -> list[str]:
    """``inScope`` entries that really do restrict a plan to *root*. (#3779)

    The obvious suggestion — the build root itself — does not work, and fails
    SILENTLY. ``sol_scope.names_a_path`` only treats a needle as a path when it
    carries a separator or a source suffix, so a single top-level segment
    ("harness") never switches the "not listed in scope.inScope" rule on: on the
    reported target that entry KEPT all 244 `contracts/` files and added 60 more
    by overriding directory-name exclusions, for a plan larger than the unscoped
    one. Suggesting it would have handed the operator a second silent no-op
    after `--scope <dir>`.

    So the suggestion is one level deeper: the root's immediate children that
    hold Solidity, which do carry a separator. The trailing-slash form is not an
    escape hatch either — ``scope_path_needles`` strips it.
    """
    rel = root.relative_to(repo).as_posix() if root.is_absolute() else root.as_posix()
    if "/" in rel:
        return [rel]
    children: list[str] = []
    try:
        entries = sorted(root.iterdir())
    except OSError:
        return [rel]
    for child in entries:
        if child.is_dir() and next(child.rglob("*.sol"), None) is not None:
            children.append(f"{rel}/{child.name}")
        elif child.is_file() and child.suffix == ".sol":
            children.append(f"{rel}/{child.name}")
    return children[:_MAX_SCOPE_SUGGESTIONS] or [rel]


#: Enough to name a staged target's clusters, short enough to read in a note.
_MAX_SCOPE_SUGGESTIONS = 6


#: The sandbox is a sibling of the target, hidden, and removed when the campaign
#: ends. A sibling rather than a child because a copy of the target INSIDE the
#: target is a tree every source-walking producer would then scan twice.
_SANDBOX_PREFIX = ".audit-core-mutation-sandbox-"

#: Pruned from the sandbox at its ROOT only: forge's own build output, which the
#: sandbox rebuilds, and a run's artefacts, which the campaign never reads. Not
#: matched deeper, because a dependency under `node_modules/` or `lib/` may
#: legitimately ship a directory of one of these names and the campaign needs the
#: dependency tree intact to compile at all.
_SANDBOX_PRUNE_AT_ROOT = frozenset({
    "out", "cache", "artifacts", "broadcast", "audit-output", "coverage",
})


def _sandbox_ignore(repo: Path):
    """`shutil.copytree` ignore callable for the mutation sandbox."""
    root = repo.resolve()

    def _ignore(directory: str, names: list[str]) -> set[str]:
        # `.git` is pruned everywhere: it is the largest thing in most targets,
        # `forge test` does not read it, and a copied `.git` invites someone to
        # run git in a tree that is not the engagement's.
        drop = {n for n in names
                if n == ".git" or n.startswith(".audit-core-")}
        if Path(directory).resolve() == root:
            drop |= {n for n in names if n in _SANDBOX_PRUNE_AT_ROOT}
        return drop

    return _ignore


def _make_sandbox(repo: Path) -> tuple[Path | None, str]:
    """Copy *repo* to a scratch tree. Returns ``(tree, note)``; tree is None on
    failure and *note* then says why."""
    dest: Path | None = None
    try:
        parent = repo.parent
        if not os.access(parent, os.W_OK):
            parent = Path(tempfile.gettempdir())
        dest = Path(tempfile.mkdtemp(prefix=_SANDBOX_PREFIX, dir=parent))
        shutil.copytree(repo, dest, symlinks=True, dirs_exist_ok=True,
                        ignore=_sandbox_ignore(repo))
    except shutil.Error as exc:
        # A per-file failure (an unreadable file in an npm cache, a dangling
        # entry) is not a reason to abandon the campaign: the mutants whose
        # files DID copy are still scoreable, and one whose file did not will
        # fail to build and be reported rather than scored.
        failed = exc.args[0] if exc.args and isinstance(exc.args[0], list) else []
        return dest, (
            f"{len(failed) or 1} file(s) could not be copied into the mutation "
            f"sandbox, so a mutant in one of them cannot build there"
        )
    except OSError as exc:
        if dest is not None:
            shutil.rmtree(dest, ignore_errors=True)
        return None, (
            f"an isolated copy of the target could not be made "
            f"({type(exc).__name__}: {exc}). The campaign does NOT fall back to "
            f"mutating the target in place"
        )
    return dest, ""


@contextlib.contextmanager
def mutation_sandbox(repo: Path) -> Iterator[tuple[Path | None, str]]:
    """Yield an isolated copy of *repo* to run a mutation campaign in.

    **Every mutant is applied here, never to the engagement tree.** The campaign
    used to patch the target's own working tree — apply, `forge test`, restore —
    and Phase 5's own design fans four specialists out CONCURRENTLY (harness,
    fuzzing, formal, mutation-coverage; see `.claude/agents/dynamic-analyst.md`,
    which launches the last three in parallel by construction). So for the whole
    length of a campaign the source every other lane was compiling and measuring
    carried a seeded fault, and nothing on disk recorded which measurements those
    were. On the run that found this, a 2000x200 stateful invariant campaign
    scored a 16.7% revert rate that was the mutant's, not the target's. That is
    not a race a careful operator can avoid; it is guaranteed by the fan-out.
    (#3819)

    Yields ``(tree, note)``. *tree* is None when the copy could not be made, and
    the caller must then degrade — falling back to the engagement tree is the
    defect this exists to remove. A non-empty *note* on a live sandbox is a
    partial copy, and belongs in the pass's own notes.

    The copy costs one tree walk and one full recompile per campaign, against N
    full `forge test` runs. It is also what makes the campaign's writes — forge's
    `out/`, `cache/`, its own scratch — land somewhere that is not the evidence.
    """
    tree, note = _make_sandbox(repo)
    if tree is None:
        yield None, note
        return
    try:
        yield tree, note
    finally:
        shutil.rmtree(tree, ignore_errors=True)


#: Written to the target's root for exactly as long as a mutant is applied to
#: one of its sources. The `finally` below restores the file and removes this;
#: if the file is still here at the start of the next run, the process that
#: wrote it died without unwinding and the source is still mutated. (#3790)
_INFLIGHT_JOURNAL = ".audit-core-mutant-inflight.json"


def restore_pending_mutant(repo: Path) -> str:
    """Undo a mutant an earlier, hard-killed run left applied. Returns a note.

    The restore in `applied_mutant` is a ``finally``, which covers every way the
    campaign can exit *in process* — an early return, an exception, a
    ``KeyboardInterrupt``. It cannot cover the ways this pass actually dies:
    the OOM killer, an MCP worker torn down at its timeout, a cancelled tool
    call. Each of those is a ``SIGKILL``, no frame unwinds, and the target is
    left carrying a live mutant — a *deleted `require`* — with nothing on disk
    saying so. Every tool and agent that reads the tree afterwards reads the
    mutated source as the target's own, and the next mutation run plans against
    it and restores it never. That is silent corruption of the evidence, and an
    in-memory guarantee is the wrong shape of guarantee against it. (#3790)

    The journal records the mutated text as well as the original, and the
    restore only fires when what is on disk is still exactly what audit-core
    wrote. A file edited since (by a human, by `git checkout`) is left alone and
    reported, because overwriting an edit to undo our own is a worse failure
    than the one this repairs.
    """
    journal = repo / _INFLIGHT_JOURNAL
    try:
        record = json.loads(journal.read_text())
    except (OSError, ValueError):
        return ""
    rel = str(record.get("file") or "")
    original = record.get("original")
    mutated = record.get("mutated")
    if not rel or not isinstance(original, str) or not isinstance(mutated, str):
        journal.unlink(missing_ok=True)
        return ""
    path = repo / rel
    try:
        current = path.read_text()
    except OSError:
        journal.unlink(missing_ok=True)
        return ""
    journal.unlink(missing_ok=True)
    if current == original:
        return ""  # already back — nothing to repair, nothing to report
    if current != mutated:
        return (
            f"a previous mutation run was killed with a mutant applied to "
            f"{rel} ({record.get('mutantId') or 'unknown mutant'}), and that "
            f"file has been modified since, so audit-core did NOT restore it. "
            f"Check {rel} against version control before trusting any result "
            f"read from it"
        )
    path.write_text(original)
    return (
        f"a previous mutation run was killed with a mutant applied to {rel} "
        f"({record.get('mutantId') or 'unknown mutant'}); the pristine source "
        f"has been restored. Any tool that read {rel} in between read a mutated "
        f"contract"
    )


@contextlib.contextmanager
def applied_mutant(repo: Path, mut: Mutant) -> Iterator[bool]:
    """Patch *mut*'s single source line for the duration of the block.

    *repo* here is a `mutation_sandbox` tree, **never** the engagement working
    tree: this function writes to the source, and a concurrent lane reading a
    seeded fault as the target's own is silent evidence corruption (#3819).
    Both call sites enter the sandbox first, and `tests/test_mutation_testing.py`
    pins that they do.

    Yields False when the plan and the file disagree (the source moved under
    us) — the mutant cannot be applied faithfully, and scoring it anyway would
    invent a verdict. The source is restored in a ``finally`` so an interrupt
    cannot leave the target modified: a mutated contract left behind would
    corrupt every later phase of the audit.

    A ``finally`` only reaches interrupts this process survives, so the pristine
    text is also journalled to disk *before* the patch and the journal removed
    *after* the restore. `restore_pending_mutant` reads it on the next run and
    repairs a tree whose mutation campaign was SIGKILLed. (#3790)

    Extracted from the campaign loop so `invariant_kill_rate` drives the same
    mutants the same way. Two implementations of "patch, run, restore" is one
    too many when the second one's whole job is to be comparable to the first.
    (#3372)
    """
    path = repo / mut.file
    try:
        original = path.read_text()
    except OSError:
        yield False
        return
    lines = original.splitlines(keepends=True)
    idx = mut.line - 1
    if not (0 <= idx < len(lines)) or mut.original not in lines[idx]:
        yield False
        return
    lines[idx] = lines[idx].replace(mut.original, mut.mutated, 1)
    patched = "".join(lines)
    journal = repo / _INFLIGHT_JOURNAL
    try:
        # The journal lands BEFORE the patch: written after it, a kill in the
        # window between the two leaves the mutant unrecorded, which is the
        # whole failure being fixed.
        journal.write_text(json.dumps({
            "mutantId": mut.id, "file": mut.file, "line": mut.line,
            "operator": mut.operator, "original": original, "mutated": patched,
        }))
    except OSError:
        journal = None  # type: ignore[assignment]
    try:
        path.write_text(patched)
        yield True
    finally:
        path.write_text(original)
        if journal is not None:
            journal.unlink(missing_ok=True)


def _run_foundry_campaign(
    repo: Path, mutants: list[Mutant], max_mutants: int,
) -> tuple[dict[str, str], str, int | None]:
    """Execute mutants against the target's Foundry suite.

    Returns ``(verdicts keyed by mutant id, note, baseline test count)``. For
    each mutant: patch the single source line, run `forge test`, and diff the
    set of FAILING test names against the baseline's — a test that was passing
    and now fails **killed** the mutant, an unchanged failure set means it
    **survived**, which is a concrete missing assertion. Every patch lands in a
    `mutation_sandbox` copy of the tree, so the engagement working tree is never
    modified and a concurrent p5 lane never compiles a seeded fault (#3819); the
    source is restored in a ``finally`` on top of that.

    The verdict used to be the exit code, which forced the baseline to be green
    and made the pass unusable on any target carrying known-red tests. The set
    difference is what makes a red baseline scorable, and it is the same rule on
    a green one: with an empty baseline set, any failure is a new failure.
    (#3769)

    This is what turns "1,254 mutants enumerated, 0 executed" into a real
    adequacy number. The pass previously invoked the engine with no target and
    no output path and asked the auditor to hand-author the verdicts, so it
    reported 0 executed on every target it ever ran against. (#3348)
    """
    verdicts: dict[str, str] = {}
    with mutation_sandbox(repo) as (tree, sandbox_note):
        if tree is None:
            # No isolated tree, no campaign. The alternative is to mutate the
            # engagement tree, which is the defect, not the fallback. (#3819)
            return verdicts, f"no campaign run: {sandbox_note}", None
        cache_root = tree / _CAMPAIGN_CACHE_DIRNAME
        baseline_persist = cache_root / "baseline"
        mutant_persist = cache_root / "mutant"
        try:
            scored, note, baseline_tests = _campaign_body(
                tree, mutants, max_mutants, verdicts,
                baseline_persist, mutant_persist)
        finally:
            shutil.rmtree(cache_root, ignore_errors=True)
        if sandbox_note:
            note += f"; {sandbox_note}"
        return scored, note, baseline_tests


def _campaign_body(
    repo: Path, mutants: list[Mutant], max_mutants: int,
    verdicts: dict[str, str], baseline_persist: Path, mutant_persist: Path,
) -> tuple[dict[str, str], str, int | None]:
    """The campaign proper. Split out so the scratch directory it writes is
    removed by one ``finally`` rather than at every early return. (#3769)"""
    ok, why, baseline_tests, baseline_failing, baseline_secs = _baseline_suite_state(
        repo, baseline_persist)
    if not ok:
        note = (
            f"no campaign run: the baseline is not usable ({why}). With no "
            f"baseline observation a mutant's own result has nothing to be "
            f"different FROM, so every verdict would be an assumption"
        )
        if why.startswith("timed out"):
            # A baseline cannot be hung by a mutation it does not carry, so a
            # timeout here means the ceiling is wrong for this tree, not that
            # the suite is. Name the knob, because the alternative an operator
            # reaches for — driving the campaign at a reduced intensity through
            # the environment — silently changes what gets measured. (#3880)
            note += (
                f". The baseline runs UNMUTATED, so this is a suite that is "
                f"large rather than one that hangs: raise the ceiling with "
                f"{TEST_TIMEOUT_VAR}=<seconds> rather than reducing the fuzz "
                f"or invariant intensity, which would score a different suite "
                f"than the project ships"
            )
        return verdicts, note, baseline_tests

    # A mutant in a file `forge build` never compiles cannot change any test
    # result, so running it records `survived` for a mutation the suite was
    # never shown. That is not a coverage gap, it is a mutation that never
    # happened. A target staged as pristine explorer sources PLUS a separate
    # buildable harness puts the whole plan there (`src = "harness"` while the
    # audit scope, correctly, names `contracts/`), and the campaign would report
    # a 0% kill rate over hundreds of mutants none of which were ever compiled.
    # Skipping them is the same rule `applied_mutant` already applies when the
    # plan and the file disagree: unscoreable is not survived. The filter runs
    # BEFORE the sampling cap, so a plan that mixes built and unbuilt files
    # spends its budget on the mutants that can actually be scored. (#3778)
    scoreable, unbuilt = mutants, 0
    build_roots = runner.foundry_source_roots(repo)
    if build_roots:
        scoreable = [m for m in mutants if _is_compiled(repo, m.file, build_roots)]
        unbuilt = len(mutants) - len(scoreable)
    if not scoreable:
        roots = ", ".join(str(r.relative_to(repo)) for r in build_roots)
        # Name the remedy in the form the operator can run. "Scope the plan to
        # the tree the Foundry profile actually builds" told them WHAT to do and
        # not with what, and the mechanism it points at (`--scope`) takes a
        # scope.json artefact rather than the source path it reads as. Two
        # operators in a row spent a pass on `--scope <dir>`, which is silently
        # a no-op. The suggestion is the profile's `src` root — the first entry,
        # `libs` being dependency roots no mutation plan wants. (#3779)
        needles = _scope_needles_for(repo, build_roots[0]) if build_roots else ["src"]
        suggested = json.dumps(needles)
        return verdicts, (
            f"no campaign run: all {unbuilt} planned mutant(s) live in files "
            f"`forge build` does not compile (this project builds {roots}), so "
            f"every one would run against an unchanged binary and be scored as "
            f"SURVIVED. A 0% kill rate from mutations the compiler never saw is "
            f"a mis-targeted plan, not an adequacy result. Scope the plan to the "
            f"tree the Foundry profile actually builds: write a scope.json whose "
            f"`inScope` is {suggested} and pass it as `mutation-test --scope "
            f"<that file>` (the flag takes the scope artefact, not a source path)"
        ), baseline_tests

    selected = scoreable if max_mutants <= 0 else scoreable[:max_mutants]

    # Calibrated against the baseline that just ran the SAME tests, so "hung"
    # is a claim about this tree rather than about a constant. (#3880)
    mutant_timeout = run_timeout(baseline_secs)
    deadline = time.monotonic() + _CAMPAIGN_TIMEOUT
    executed = 0
    stopped_early = ""
    #: Mutants under which a test that FAILED at baseline stopped failing. The
    #: suite distinguished the mutant, but not by the rule this pass scores on,
    #: so they are counted as survivors and the count is reported rather than
    #: dropped: a run with many of these is one whose baseline is unstable
    #: (a fuzz seed, a timestamp) and whose score deserves suspicion. (#3769)
    recovered = 0

    # Group by file so each source is read and restored once per mutant rather
    # than once per file-load.
    for mut in selected:
        if time.monotonic() >= deadline:
            stopped_early = (
                f"campaign stopped at the {_CAMPAIGN_TIMEOUT}s ceiling after "
                f"{executed} mutant(s)"
            )
            break
        with applied_mutant(repo, mut) as ok:
            if not ok:
                # The plan and the file disagree (the source moved under us), so
                # this mutant cannot be applied faithfully. Skipping it is
                # correct; silently scoring it would not be.
                continue
            # Start this mutant from the baseline's persisted counterexamples,
            # never from the previous mutant's. (#3769)
            shutil.rmtree(mutant_persist, ignore_errors=True)
            if baseline_persist.is_dir():
                shutil.copytree(baseline_persist, mutant_persist)
            proc = runner.run(
                _forge_test_cmd(repo), cwd=repo, timeout=mutant_timeout,
                env=_campaign_env(mutant_persist),
            )
            rc = getattr(proc, "returncode", 1)
            out = ((getattr(proc, "stdout", "") or "")
                   + (getattr(proc, "stderr", "") or ""))
            if runner.result_skip_reason(proc):
                verdicts[mut.id] = "timeout"
            else:
                failing = failing_test_names(out)
                if failing - baseline_failing:
                    # A test that was not failing before is failing now: the
                    # suite SAW the mutation. This is the only kill rule.
                    verdicts[mut.id] = "killed"
                elif rc != 0 and not failing:
                    # Non-zero exit with no readable failure: the mutant did not
                    # build, or the run aborted. The compiler caught it, which
                    # is the verdict this pass has always given that case.
                    verdicts[mut.id] = "killed"
                else:
                    verdicts[mut.id] = "survived"
                    if baseline_failing - failing:
                        recovered += 1
            executed += 1

    note = (
        f"executed {executed} of {len(mutants)} planned mutant(s) against the "
        f"target's Foundry suite"
    )
    if unbuilt:
        note += (
            f"; {unbuilt} planned mutant(s) were NOT scored because their file "
            f"is outside the Foundry build, so the mutation could not reach any "
            f"test. They are unscoreable, not survivors"
        )
    if not target_has_own_foundry_tests(repo):
        # The score is real, but it is not the project's. Saying "the target's
        # Foundry suite" for a tree that has none would credit the project with
        # adequacy that audit-core's own generated properties supplied. (#3778)
        #
        # State the OBSERVATION, not a verdict on the client's engineering.
        # This said "the target carries NO test suite of its own", which is a
        # universal claim built from a Foundry-scoped look: `forge test` is the
        # only thing this campaign can drive, so a project that tests in
        # Hardhat, Truffle or Brownie is invisible to it. On a real engagement
        # that sentence was emitted about a target carrying a 122-test Hardhat
        # suite at 100% statement/branch/function/line coverage. Phase 8 reads
        # this artefact, so the sentence was one hop from a client report --
        # not a missing measurement but a confident false assertion about the
        # client's codebase, which is the worst thing an audit tool can do. It
        # also quietly reframed the score, turning "audit-core's generated
        # properties caught 21%" into an implied claim about the project's own
        # test adequacy. (#3882)
        searched = runner.foundry_test_dir(repo)
        try:
            where = str(searched.relative_to(repo))
        except ValueError:
            where = str(searched)
        note += (
            f"; NO Foundry test of the target's own was found under {where}/, "
            f"so this was scored against audit-core's own generated harnesses "
            f"under {runner.AUDIT_CORE_TEST_SUBDIR}/. The number says what "
            f"those properties detect, and it is NOT a measurement of the "
            f"project's own tests either way: a suite written for Hardhat, "
            f"Truffle or Brownie cannot be driven by `forge test` and is "
            f"neither measured nor denied by this result"
        )
    if baseline_failing:
        sample = ", ".join(sorted(baseline_failing)[:_BASELINE_FAILURE_SAMPLE])
        note += (
            f"; the baseline suite is RED: {len(baseline_failing)} test(s) "
            f"already fail on the unmutated tree and are EXCLUDED from the kill "
            f"signal, so a mutant counts as killed only when it adds a failing "
            f"test the baseline did not have (e.g. {sample})"
        )
    if recovered:
        note += (
            f"; under {recovered} mutant(s) a baseline failure stopped failing. "
            f"That is a difference the suite saw but not a new detection, so "
            f"they are counted as SURVIVORS; a large count means the baseline "
            f"itself is unstable and the score should be re-measured"
        )
    if baseline_tests is None:
        # Not a refusal: the count is the only thing that could not be read, and
        # the exit-code gate still ran. Say so, because a score whose denominator
        # is unverified reads exactly like one whose denominator is 60. (#3530)
        note += (
            "; the baseline executed-test count could NOT be read from `forge "
            "test` output, so a vacuous run (a filter that matches nothing) "
            "would not have been caught by the count gate"
        )
    else:
        note += f", over a baseline of {baseline_tests} executed test(s)"
    if max_mutants > 0 and len(scoreable) > max_mutants:
        note += (
            f"; the plan was SAMPLED at {max_mutants} (pass max_mutants=0 for "
            f"the full census), so the score is an estimate over that sample, "
            f"not over all {len(scoreable)}"
        )
    if stopped_early:
        note += f". {stopped_early}"
    return verdicts, note, baseline_tests


def run_mutation_testing(
    repo: Path,
    *,
    scope: dict | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    max_per_file: int | None = None,
    max_mutants: int = DEFAULT_MAX_MUTANTS,
    run_campaign: bool = False,
) -> dict:
    """Build the mutation plan and, when asked, actually score it.

    Returns a ``MutationResults`` payload as a dict. Degrades gracefully with no
    engine (status ``planned``) and never invokes tools when *skip_tools*.

    *run_campaign* drives the mutants against the target's own Foundry suite —
    patch a line, ``forge test``, read the verdict off the exit code, restore.
    It defaults to **False** here because it costs one full test run per mutant
    (it edits an isolated `mutation_sandbox` copy of the tree, never the
    engagement tree — #3819); the ``mutation-test`` CLI command and the
    ``mutation_test`` MCP tool both turn it on, which is where a real audit picks
    it up. Without it this pass only ever *plans*, which is why it reported
    "1,254 mutants enumerated, 0 executed" on every target it had ever run
    against. (#3348)

    *max_mutants* caps the campaign (0 = the full census). The default samples,
    because each mutant is a full ``forge test``.
    """
    # Repair the tree BEFORE the plan is read off it: a mutant an earlier
    # SIGKILLed run left applied would otherwise be planned against as if it
    # were the target's own source. (#3790)
    recovery_note = restore_pending_mutant(repo)

    # Surface what the scope filter dropped: a silent exclusion made
    # `filesAnalyzed` under-report with no indication anything was skipped. (#2318)
    selection = select_sol_sources(repo, scope)
    sol_files = selection.files
    mutants, truncated = _generate_plan(repo, sol_files, max_per_file)

    engine, binary, available = _detect_engine()
    tool_invoked = False
    engine_rc: int | None = None
    engine_error = ""
    status = "planned"

    if available and not skip_tools and runner.which("forge"):
        # Best-effort: let the engine run its campaign; it (or a CI adapter)
        # drops per-mutant verdicts into mutation-verdicts.json, which we fold
        # in below. Invoke the detected *binary* with its engine-appropriate
        # subcommand (issue #1826). A failure here never aborts the plan.
        cmd = [binary, *_ENGINE_SUBCOMMANDS.get(engine, [])]
        # The command carries no target, config or output path, so e.g.
        # `vertigo run` fails immediately — and the outcome was swallowed by a
        # bare `except: pass` while `toolInvoked: true` implied a campaign had
        # been meaningfully attempted. Capture the return code and surface a
        # failure in the notes; only claim `toolInvoked` when the process
        # actually started. (#2320)
        try:
            proc = runner.run(cmd, cwd=repo, timeout=1800)
            # The process started, which is all `toolInvoked` ever meant.
            tool_invoked = True
            engine_rc = getattr(proc, "returncode", None)
            tail = (
                getattr(proc, "stderr", "") or getattr(proc, "stdout", "") or ""
            ).strip().splitlines()
            engine_error = tail[-1][:200] if tail else ""
        except Exception as exc:  # noqa: BLE001 — engine failure must not break the plan
            engine_rc, engine_error = -1, f"{type(exc).__name__}: {exc}"[:200]

    # Drive the campaign ourselves when the target is a Foundry project. This is
    # what makes the pass *measure* adequacy instead of only planning it: every
    # engine path above hands the auditor a plan and asks them to produce the
    # verdicts by hand, so "0 executed" was the outcome on every target. A
    # hand-authored mutation-verdicts.json still wins, since it may carry a
    # fuller campaign than the sample below. (#3348)
    campaign_note = ""
    baseline_tests: int | None = None
    intensity: CampaignIntensity | None = None
    if (run_campaign and not skip_tools and mutants
            and runner.which("forge") and (repo / "foundry.toml").is_file()):
        # Read next to the campaign, not inside it: `forge config --json`
        # resolves the merged configuration and writes nothing (verified against
        # forge 1.7.1), and the sandbox is a copy of this tree carrying the same
        # `foundry.toml` under the same environment, so the settings it reports
        # are the ones the campaign's own `forge test` will use. (#3880)
        intensity = campaign_intensity(
            repo, _campaign_env(repo / _CAMPAIGN_CACHE_DIRNAME / "baseline"))
        campaign_verdicts, campaign_note, baseline_tests = _run_foundry_campaign(
            repo, mutants, max_mutants)
        campaign_note += intensity_note(intensity)
        if campaign_verdicts and _apply_verdicts(mutants, campaign_verdicts) > 0:
            status = "run"

    verdicts = _load_verdicts(output_dir)
    if verdicts and _apply_verdicts(mutants, verdicts) > 0:
        status = "run"

    counts, by_file = _summarise(mutants)
    survivors = [
        MutationSurvivor(
            id=m.id, file=m.file, line=m.line, operator=m.operator,
            snippet=m.snippet,
            reason="mutant not caught by the suite (test-adequacy gap)",
        )
        for m in mutants if m.status == "survived"
    ]

    # The score used to divide by the *verdicted* mutants only, so a partial or
    # crashed engine run (one verdict against a 40-mutant plan) reported perfect
    # test adequacy — 100% — which `fold_into_test_results` handed to p7/p8 as
    # suite adequacy. Score over the whole plan: an unverdicted mutant is not a
    # kill. When the run is partial, say so rather than quietly rescaling. (#2271)
    scored = counts["killed"] + counts["survived"]
    total = len(mutants)
    partial = status == "run" and total > 0 and scored < total
    score: float | None = (
        round(counts["killed"] / total, 4) if status == "run" and total else None
    )

    if status == "run":
        driver = "audit-core Foundry campaign" if campaign_note else engine
        notes = (
            f"{driver} run over {len(sol_files)} file(s): "
            f"{counts['killed']} killed, {counts['survived']} survived"
            + (f", mutation score {score:.1%}" if score is not None else "")
        )
        if campaign_note:
            notes += f". {campaign_note}"
        if partial:
            notes += (
                f". PARTIAL: only {scored} of {total} planned mutant(s) carry a "
                f"verdict; the {total - scored} unverdicted one(s) count as "
                f"not-killed, so the score is a lower bound on adequacy"
            )
    elif campaign_note:
        # The campaign was attempted and decided nothing — say which, because
        # "0 executed" with no reason is the failure this pass kept shipping.
        notes = (
            f"NO mutation score: {campaign_note}. The static plan "
            f"({len(mutants)} candidate mutants) stands, but test-suite "
            f"adequacy is UNMEASURED: treat every mutant as live."
        )
    elif available:
        notes = (
            f"{engine} available but no verdicts produced; showing the static "
            f"mutation plan ({len(mutants)} candidate mutants). Drop per-mutant "
            f"verdicts in p5_dynamic_analysis/mutation-verdicts.json to score."
        )
        if tool_invoked and engine_rc:
            # audit-core invokes the engine with no target/config, so this is
            # the expected outcome rather than a surprise — say so. (#2320)
            notes += (
                f" `{' '.join(cmd)}` exited {engine_rc}"
                + (f": {engine_error}" if engine_error else "")
                + ". audit-core does not pass the engine a target or output "
                "path; run it yourself and drop the verdicts in."
            )
    else:
        notes = (
            f"no mutation engine on PATH; static mutation plan only "
            f"({len(mutants)} candidate mutants across {len(sol_files)} file(s)). "
            f"Install vertigo / gambit / universalmutator to score the suite."
        )

    # The truncation was recorded only inside `truncatedFiles`, which nothing
    # surfaces. A reader of `totalMutants` saw a 40-mutant plan and no sign that
    # 78% of the candidates had been dropped by a per-file default. (#3660)
    dropped_total = sum(t.dropped for t in truncated)
    if dropped_total:
        notes = (notes + ". " if notes else "") + (
            f"the plan was truncated: {dropped_total} of "
            f"{len(mutants) + dropped_total} candidate mutant(s) dropped by the "
            f"per-file cap, in line order. Adequacy is measured against the "
            f"{len(mutants)} that remain"
        )

    # A plan with no mutants because the scope needles matched no file reads
    # exactly like a plan with nothing worth mutating. Say which. (#3698)
    blind = selection.empty_selection_note("The mutation plan is empty")
    if blind:
        notes = f"{blind} {notes}"

    # First, because it is about the integrity of the tree every other phase
    # reads, not about this pass's own result. (#3790)
    if recovery_note:
        notes = f"RECOVERED: {recovery_note}. {notes}"

    result = MutationResults(
        engine=engine,
        engineAvailable=available,
        toolInvoked=tool_invoked,
        status=status,
        filesAnalyzed=len(sol_files),
        excludedFiles=[
            f"{path} ({reason})" for path, reason in sorted(selection.excluded.items())
        ],
        operators=list(_OPERATORS),
        totalMutants=len(mutants),
        candidateMutants=len(mutants) + sum(t.dropped for t in truncated),
        killed=counts["killed"],
        survived=counts["survived"],
        timeout=counts["timeout"],
        uncovered=counts["uncovered"],
        mutationScore=score,
        baselineTestsExecuted=baseline_tests,
        campaignIntensity=intensity,
        mutants=mutants,
        survivors=survivors,
        byFile=by_file,
        truncatedFiles=truncated,
        notes=notes,
    )
    return result.to_dict()


_MAX_FOLDED_SURVIVORS = 5


#: How much of the engine's own error is carried into `mutationSummary`.
_ENGINE_ERROR_CHARS = 300


def _engine_error(result: dict) -> str:
    """The engine's own failure text, truncated. Pure. (#3596)"""
    for key in ("error", "notes"):
        text = str((result or {}).get(key) or "").strip()
        if text:
            return (
                text if len(text) <= _ENGINE_ERROR_CHARS
                else text[:_ENGINE_ERROR_CHARS - 1] + "…"
            )
    return ""

def summarize_for_test_results(result: dict | None) -> dict | None:
    """Compact mutation-adequacy summary for folding into ``test-results.json``.

    Returns None when there is no mutation evidence (absent/empty result), so the
    fold degrades to a clean no-op instead of injecting an empty block. (#1277)
    """
    if not result or not isinstance(result, dict):
        return None
    total = int(result.get("totalMutants") or 0)
    survivors = [s for s in (result.get("survivors") or []) if isinstance(s, dict)]
    if total == 0 and not survivors:
        return None
    status = result.get("status") or "planned"
    killed = int(result.get("killed") or 0)
    survived = int(result.get("survived") or 0)
    return {
        "engine": result.get("engine") or "",
        "status": status,
        # `status: planned` beside `totalMutants: 472` reads as a campaign that
        # ran and killed nothing. It is the opposite: the plan was built and no
        # mutant was ever executed, so the suite's adequacy is UNMEASURED, not
        # zero. Say which, with the engine's own error when there is one. (#3279)
        "notRun": status != "run",
        # This summary is folded into `test-results.json`, and "see notes"
        # pointed at THAT file's `notes` — which is the collector's message
        # ("Collected from 1 result files. Violations: 11…"), written by a
        # different producer and saying nothing about a mutation engine. The
        # engine's error lives in `mutation-results.json`. The whole reason
        # `mutationSummary` exists is so p7/p8 do not have to open a second
        # file (#1277), and a pointer that requires opening it gives that up.
        # Carry a truncated copy. (#3596)
        "notRunReason": (
            "" if status == "run" else
            f"{total} mutant(s) enumerated, none executed: mutation adequacy is "
            f"unmeasured, not zero. Engine: "
            + (_engine_error(result) or "no error recorded")
        ),
        "mutationScore": result.get("mutationScore"),
        "totalMutants": total,
        "killed": killed,
        "survived": survived,
        "topSurvivors": [
            {
                "id": s.get("id") or "",
                "file": s.get("file") or "",
                "line": int(s.get("line") or 0),
                "operator": s.get("operator") or "",
                "snippet": s.get("snippet") or "",
            }
            for s in survivors[:_MAX_FOLDED_SURVIVORS]
        ],
    }


def fold_into_test_results(existing: dict | None, result: dict) -> dict:
    """Fold a compact mutation summary onto a ``test-results.json`` dict.

    Sets ``mutationSummary`` (mutationScore + survivor evidence) so p7/p8 can read
    mutation adequacy from the single artefact they already consume. No-op on
    absent/empty mutation results. (#1277)"""
    data = dict(existing) if existing else DynamicAnalysisResults().to_dict()
    summary = summarize_for_test_results(result)
    if summary is not None:
        data["mutationSummary"] = summary
    # Idempotent: folding the same run twice (halmos_check then
    # formal_verify, or a re-run while tuning) must not duplicate a
    # violation or a proven property. (#2254, #2295)
    return dedupe_dynamic_results(data)
