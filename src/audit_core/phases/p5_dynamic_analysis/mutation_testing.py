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
import re
import shutil
import time
from collections.abc import Iterator
from pathlib import Path

from audit_core import runner
from audit_core.dyn_dedupe import dedupe_dynamic_results
from audit_core.models import (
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

#: Per-mutant `forge test` ceiling. A mutant can turn a bounded loop unbounded,
#: so a mutant that hangs is a *timeout* verdict, not a stuck campaign.
_FORGE_TEST_TIMEOUT = 180

#: The whole campaign's wall-clock ceiling.
_CAMPAIGN_TIMEOUT = 3600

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


def target_has_own_foundry_tests(repo: Path) -> bool:
    """Whether *repo* carries a Foundry test outside audit-core's generated dir.

    Any ``.sol`` under the profile's test root that is not inside
    ``test/<AUDIT_CORE_TEST_SUBDIR>/`` counts. That is deliberately generous —
    a bare fixture or mock with no ``test`` function counts too — because the
    generous answer keeps :func:`_forge_test_cmd` on the exclusion it has always
    used, and the baseline's own 0-test gate still catches a tree whose only
    non-generated files turn out to collect nothing.
    """
    test_root = runner.foundry_test_dir(repo)
    if not test_root.is_dir():
        return False
    generated = test_root / runner.AUDIT_CORE_TEST_SUBDIR
    for path in test_root.rglob("*.sol"):
        if path == generated or generated in path.parents:
            continue
        return True
    return False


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
    """
    cmd = ["forge", "test"]
    if target_has_own_foundry_tests(repo):
        cmd += ["--no-match-path", f"*/{runner.AUDIT_CORE_TEST_SUBDIR}/*"]
    return cmd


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
    # True between an invariant failure's reason line and the line that finally
    # names the test; see `_FAIL_CONTINUATION_RE`.
    pending = False
    for line in text.splitlines():
        context = _SUITE_CONTEXT_RE.match(line)
        if context:
            suite, pending = context.group(1), False
            continue
        named = _FAIL_LINE_RE.match(line)
        if named:
            names.add(f"{suite}::{named.group(1)}" if suite else named.group(1))
            pending = False
            continue
        if _FAIL_HEAD_RE.match(line):
            pending = True
            continue
        if pending:
            cont = _FAIL_CONTINUATION_RE.match(line)
            if cont:
                names.add(f"{suite}::{cont.group(1)}" if suite else cont.group(1))
                pending = False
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
) -> tuple[bool, str, int | None, frozenset[str]]:
    """The unmutated tree's own result: usable, why not, tests run, tests failing.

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
    """
    proc = runner.run(
        _forge_test_cmd(repo), cwd=repo, timeout=_FORGE_TEST_TIMEOUT,
        env=_campaign_env(persist_dir) if persist_dir else None,
    )
    rc = getattr(proc, "returncode", 1)
    out = (getattr(proc, "stdout", "") or "") + (getattr(proc, "stderr", "") or "")
    tests = executed_test_count(out)
    failing = frozenset(failing_test_names(out))
    skipped = runner.result_skip_reason(proc)
    if skipped:
        return False, skipped, tests, frozenset()
    if tests == 0:
        return False, (
            "the baseline `forge test` run executed 0 tests, so "
            "every mutant would 'pass' and be scored as surviving. A 0% kill "
            "rate from a run with no tests is a broken invocation, not a "
            "coverage result. Check the test filter (forge matches the test "
            "SIGNATURE, `name()`, so an anchored `--match-test '^name$'` "
            "matches nothing) and that the tests compile in this tree"
        ), 0, frozenset()
    if rc != 0 and not failing:
        return False, (
            f"`forge test` exited {rc} and NOT ONE failing test name could be "
            f"read from its output, so there is no baseline failure set to "
            f"score a mutant's failures against. That is a build failure (or an "
            f"unrecognised forge output format), not a red suite: every mutant "
            f"would fail the same way and read as killed for the compiler's "
            f"work"
        ), tests, frozenset()
    return True, "", tests, failing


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


@contextlib.contextmanager
def applied_mutant(repo: Path, mut: Mutant) -> Iterator[bool]:
    """Patch *mut*'s single source line for the duration of the block.

    Yields False when the plan and the file disagree (the source moved under
    us) — the mutant cannot be applied faithfully, and scoring it anyway would
    invent a verdict. The source is restored in a ``finally`` so an interrupt
    cannot leave the target modified: a mutated contract left behind would
    corrupt every later phase of the audit.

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
    try:
        lines[idx] = lines[idx].replace(mut.original, mut.mutated, 1)
        path.write_text("".join(lines))
        yield True
    finally:
        path.write_text(original)


def _run_foundry_campaign(
    repo: Path, mutants: list[Mutant], max_mutants: int,
) -> tuple[dict[str, str], str, int | None]:
    """Execute mutants against the target's Foundry suite.

    Returns ``(verdicts keyed by mutant id, note, baseline test count)``. For
    each mutant: patch the single source line, run `forge test`, and diff the
    set of FAILING test names against the baseline's — a test that was passing
    and now fails **killed** the mutant, an unchanged failure set means it
    **survived**, which is a concrete missing assertion. The source is restored
    in a ``finally`` so an interrupt cannot leave the target modified.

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
    cache_root = repo / _CAMPAIGN_CACHE_DIRNAME
    baseline_persist = cache_root / "baseline"
    mutant_persist = cache_root / "mutant"
    try:
        return _campaign_body(
            repo, mutants, max_mutants, verdicts, baseline_persist, mutant_persist)
    finally:
        shutil.rmtree(cache_root, ignore_errors=True)


def _campaign_body(
    repo: Path, mutants: list[Mutant], max_mutants: int,
    verdicts: dict[str, str], baseline_persist: Path, mutant_persist: Path,
) -> tuple[dict[str, str], str, int | None]:
    """The campaign proper. Split out so the scratch directory it writes is
    removed by one ``finally`` rather than at every early return. (#3769)"""
    ok, why, baseline_tests, baseline_failing = _baseline_suite_state(
        repo, baseline_persist)
    if not ok:
        return verdicts, (
            f"no campaign run: the baseline is not usable ({why}). With no "
            f"baseline observation a mutant's own result has nothing to be "
            f"different FROM, so every verdict would be an assumption"
        ), baseline_tests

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
                _forge_test_cmd(repo), cwd=repo, timeout=_FORGE_TEST_TIMEOUT,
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
        note += (
            f"; the target carries NO test suite of its own, so this was "
            f"scored against audit-core's own generated harnesses under "
            f"{runner.AUDIT_CORE_TEST_SUBDIR}/. The number says what those "
            f"properties detect, not what the project's tests detect"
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
    It defaults to **False** here because it edits the target's working tree and
    costs one full test run per mutant; the ``mutation-test`` CLI command and the
    ``mutation_test`` MCP tool both turn it on, which is where a real audit picks
    it up. Without it this pass only ever *plans*, which is why it reported
    "1,254 mutants enumerated, 0 executed" on every target it had ever run
    against. (#3348)

    *max_mutants* caps the campaign (0 = the full census). The default samples,
    because each mutant is a full ``forge test``.
    """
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
    if (run_campaign and not skip_tools and mutants
            and runner.which("forge") and (repo / "foundry.toml").is_file()):
        campaign_verdicts, campaign_note, baseline_tests = _run_foundry_campaign(
            repo, mutants, max_mutants)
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
