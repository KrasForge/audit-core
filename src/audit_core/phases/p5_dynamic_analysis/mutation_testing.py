"""Phase 5.10 — mutation testing.

Mutation testing measures *test-suite adequacy*: it seeds small faults
("mutants") into the contract source, runs the suite against each, and reports
which mutants **survive** — i.e. bugs the tests would not catch. A surviving
mutant is a concrete, localised test gap; the mutation score (killed / total
run) is a single adequacy number.

This pass is offline-first. It always produces the **mutation plan** — the set
of candidate mutants a proper engine would generate — by a light structural scan
of the in-scope Solidity, so an auditor sees exactly where the suite must have
assertions even with no tool installed. When a mutation engine (`vertigo` /
`vertigo-rs`, `gambit`, or `universalmutator`) is on ``PATH`` and ``skip_tools``
is false, the pass invokes it and folds any per-mutant verdicts it emits (via a
``mutation-verdicts.json`` interchange file in the output dir) into a real
mutation score. Absent an engine, the plan stands on its own and the score is
left unset.

Mutation operators applied by the static planner:

- ``AOR``          arithmetic-operator replacement (``+``↔``-``, ``*``↔``/``)
- ``ROR``          relational-operator replacement (``>``↔``<``, ``==``↔``!=``…)
- ``BOR``          boundary shift on a relation (``>=``↔``>``, ``<``↔``<=``)
- ``LOR``          logical-operator replacement (``&&``↔``||``)
- ``guard-removal``  deletion of a ``require(...)`` / ``assert(...)`` guard
- ``literal-flip``   boolean-literal flip (``true``↔``false``)
"""

from __future__ import annotations

import json
import re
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
_ENGINES: tuple[tuple[str, str], ...] = (
    ("vertigo-rs", "vertigo-rs"),
    ("vertigo", "vertigo"),
    ("gambit", "gambit"),
    ("mutate", "universalmutator"),
)

# Engine-appropriate campaign invocation: the subcommand to append after the
# *binary*. vertigo / vertigo-rs take a ``run`` subcommand; gambit takes
# ``mutate``; universalmutator's binary is already ``mutate`` and takes no
# subcommand. Invoking a binary with the wrong subcommand (e.g. the old
# ``universalmutator run`` — wrong name *and* wrong subcommand) never runs the
# campaign, so the in-process trigger was dead for gambit/universalmutator
# (issue #1826). Missing entries fall back to no subcommand.
_ENGINE_SUBCOMMANDS: dict[str, list[str]] = {
    "vertigo-rs": ["run"],
    "vertigo": ["run"],
    "gambit": ["mutate"],
    "universalmutator": [],
}

_OPERATORS = ["AOR", "ROR", "BOR", "LOR", "guard-removal", "literal-flip"]

# Per-file mutant cap so a large file cannot swamp the plan; the drop count is
# always reported (never a silent truncation).
_DEFAULT_MAX_PER_FILE = 40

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

# Lines we never mutate: comments, pragmas, imports, blank.
_SKIP_LINE_RE = re.compile(r"^\s*(//|/\*|\*|pragma\b|import\b|@|$)")


def _snippet(line: str) -> str:
    return line.strip()[:160]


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
    repo: Path, sol_files: list[str], max_per_file: int,
) -> tuple[list[Mutant], list[TruncatedFile]]:
    """Generate candidate mutants for every in-scope file, capped per file."""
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


def run_mutation_testing(
    repo: Path,
    *,
    scope: dict | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    max_per_file: int = _DEFAULT_MAX_PER_FILE,
) -> dict:
    """Build the mutation plan and, when an engine is available, a score.

    Returns a ``MutationResults`` payload as a dict. Degrades gracefully with no
    engine (status ``planned``) and never invokes tools when *skip_tools*.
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
        notes = (
            f"{engine} run over {len(sol_files)} file(s): "
            f"{counts['killed']} killed, {counts['survived']} survived"
            + (f", mutation score {score:.1%}" if score is not None else "")
        )
        if partial:
            notes += (
                f" — PARTIAL: only {scored} of {total} planned mutant(s) carry a "
                f"verdict; the {total - scored} unverdicted one(s) count as "
                f"not-killed, so the score is a lower bound on adequacy"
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
                + " — audit-core does not pass the engine a target or output "
                "path; run it yourself and drop the verdicts in."
            )
    else:
        notes = (
            f"no mutation engine on PATH; static mutation plan only "
            f"({len(mutants)} candidate mutants across {len(sol_files)} file(s)). "
            f"Install vertigo / gambit / universalmutator to score the suite."
        )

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
        killed=counts["killed"],
        survived=counts["survived"],
        timeout=counts["timeout"],
        uncovered=counts["uncovered"],
        mutationScore=score,
        mutants=mutants,
        survivors=survivors,
        byFile=by_file,
        truncatedFiles=truncated,
        notes=notes,
    )
    return result.to_dict()


_MAX_FOLDED_SURVIVORS = 5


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
        # The engine's own error lands in `notes` on the full result, which the
        # artefact keeps; this stays a short verdict rather than duplicating it.
        "notRunReason": (
            "" if status == "run" else
            f"{total} mutant(s) enumerated, none executed — mutation adequacy is "
            f"unmeasured, not zero; see notes for the engine's own error"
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
