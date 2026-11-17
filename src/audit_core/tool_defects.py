"""The mid-run framework-defect record.

An audit finds bugs in the target. It also, routinely, finds bugs in
audit-core itself — a wrapper calling a subcommand that does not exist, a
detector whose regex cannot see the declaration in front of it, a producer that
reports `[]` because its vocabulary is a closed list. Every one of those was
found by an agent running a phase and noticing the answer was wrong.

Until now the only way to act on that was to stop, file an issue, and finish
the audit on the broken tool. The `tool-debugger` agent closes the loop
in-run: it reproduces the defect, fixes the framework, re-runs the tool, and
the audit continues on the corrected result.

**That makes the run's provenance non-trivial, which is what this module is
for.** After a mid-run fix the artifacts on disk came from two different
versions of audit-core, and nothing else on the record says which. A reader
comparing `p3` output against `p1` output would be comparing answers from
different frameworks with no marker between them. So every fix writes a
`ToolDefect` naming the tool, the two framework revisions, what was re-run, and
what was NOT — and `validate` refuses to call such a run clean until every
invalidated artifact has been regenerated.

The `verdict` field carries the other half of the discipline. Not every report
of "this tool is wrong" is a framework defect: the most dangerous failure mode
available to a self-repairing pipeline is to loosen a zero-false-positive
detector until the finding an agent expected appears. A report that turns out
to describe the TARGET's behaviour, or that does not reproduce, is recorded
with that verdict and no code change — the investigation is still worth having
on the record, and a `rejected` row is evidence the guard held.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

#: The file, beside `phase-ledger.json`, under the audit-output root.
DEFECTS_FILE = "tool-defects.json"

#: The framework revision this PROCESS is running, captured once at import.
#:
#: The MCP server is a long-lived process that imported `audit_core` at
#: startup. Editing `src/audit_core/**` on disk does not change what that
#: process will execute: Python has already compiled and bound the old
#: modules, and `from X import Y` in a third module holds a reference the
#: edit cannot reach. So the single most natural way to finish a mid-run
#: fix — "call the MCP tool again" — re-runs the DEFECTIVE code and returns
#: an artifact that looks corrected because the source was corrected.
#:
#: Two consequences, both handled rather than documented away:
#:
#: * the re-run goes through the **CLI**, in a fresh subprocess that imports
#:   from disk (:func:`rerun_command`). CLI/MCP parity is a guarantee this repo
#:   already enforces and tests, so the mirrored subcommand exists for every
#:   tool and runs the same orchestrator;
#: * the server stays stale for everything *else* until it is restarted, so
#:   :func:`server_is_stale` says so and the record carries
#:   `serverRestartRequired`.
#:
#: `importlib.reload` is deliberately not attempted. audit-core's modules hold
#: frozen tables, dataclasses whose identity `isinstance` depends on, and
#: cross-module `from … import …` bindings a reload cannot rebind; a partial
#: reload produces a process running two versions of itself, which is a worse
#: and much quieter failure than a stale one.
_PROCESS_REV: str = ""

#: What the investigation concluded. Only `framework-defect` may carry a code
#: change; the other three are recorded findings about the report itself.
VERDICTS: frozenset[str] = frozenset({
    "framework-defect",   # audit-core was wrong; fixed, re-run
    "target-property",    # the tool was right and the target really is like that
    "unreproducible",     # could not be made to happen again
    "wont-fix",           # real, but out of scope to fix mid-run; recorded
})

#: Whether the corrected tool was re-run and what came back.
RERUN_STATES: frozenset[str] = frozenset({
    "clean",        # re-ran, and the artifact is now right
    "still-wrong",  # re-ran, and it is STILL wrong — the fix was not the fix
    "not-rerun",    # not re-run (no code changed, or re-running is blocked)
})


@dataclass
class ToolDefect:
    """One framework defect found mid-run, and what was done about it."""

    tool: str = ""
    phase: str = ""
    #: What the calling agent actually observed — the wrong output, verbatim
    #: where it is short. This is the evidence; everything below is inference.
    symptom: str = ""
    #: The root cause in audit-core's own source, named concretely.
    diagnosis: str = ""
    verdict: str = "framework-defect"
    #: Source files changed by the fix. Empty for every verdict but
    #: `framework-defect` — and an empty list on THAT verdict is a
    #: contradiction `validate` reports.
    filesChanged: list[str] = field(default_factory=list)
    #: The test that now pins the corrected behaviour. A fix with no regression
    #: test is a fix that will be undone by the next refactor.
    regressionTest: str = ""
    rerun: str = "not-rerun"
    #: Artifacts written BEFORE the fix, by the defective tool or by anything
    #: downstream of it. These came from the old framework and have to be
    #: regenerated before the run can read as consistent.
    artifactsInvalidated: list[str] = field(default_factory=list)
    #: The framework revision before and after. Together they are the exact
    #: statement of "this audit ran on two versions of audit-core".
    revBefore: str = ""
    revAfter: str = ""
    #: Whether a long-lived MCP server was running when the fix landed and is
    #: therefore still executing the old modules. Cleared by restarting it —
    #: not by anything the agent can do from inside the stale process.
    serverRestartRequired: bool = False
    #: How the corrected tool was re-run. `cli` is the only value that proves
    #: the fix was exercised: an `mcp` re-run inside a stale server re-ran the
    #: defect. Empty when nothing was re-run.
    rerunVia: str = ""
    reportedBy: str = ""
    at: str = ""
    #: When the re-run was closed out, and with what evidence. Empty on a row
    #: whose re-run has not happened. Written only by :func:`update_rerun`, and
    #: `at` above is deliberately NOT touched by it: the two timestamps are the
    #: two moments, and collapsing them would hide that the fix and its
    #: verification are separate events. (#3689)
    rerunAt: str = ""
    rerunEvidence: str = ""

    def to_dict(self) -> dict:
        return {
            "tool": self.tool,
            "phase": self.phase,
            "symptom": self.symptom,
            "diagnosis": self.diagnosis,
            "verdict": self.verdict,
            "filesChanged": list(self.filesChanged),
            "regressionTest": self.regressionTest,
            "rerun": self.rerun,
            "artifactsInvalidated": list(self.artifactsInvalidated),
            "revBefore": self.revBefore,
            "revAfter": self.revAfter,
            "serverRestartRequired": self.serverRestartRequired,
            "rerunVia": self.rerunVia,
            "reportedBy": self.reportedBy,
            "at": self.at,
            "rerunAt": self.rerunAt,
            "rerunEvidence": self.rerunEvidence,
        }


def defects_path(output_dir: Path | str) -> Path:
    return Path(output_dir) / DEFECTS_FILE


def framework_rev(repo: Path | str | None = None) -> str:
    """The audit-core revision, or ``""`` when it cannot be determined.

    Degrades silently: a framework installed from a wheel has no git tree, and
    a defect record without a revision is still worth far more than no record.
    """
    root = Path(repo) if repo else Path(__file__).resolve().parent.parent.parent
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=10, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return out.stdout.strip() if out.returncode == 0 else ""


def pin_process_rev(rev: str = "") -> str:
    """Record the revision this process is executing. Idempotent.

    Called once by the MCP server at startup and by the CLI at dispatch. The
    first call wins, so a later fix cannot retroactively make the process look
    current.
    """
    global _PROCESS_REV
    if not _PROCESS_REV:
        _PROCESS_REV = rev or framework_rev()
    return _PROCESS_REV


def process_rev() -> str:
    """The revision this process is executing, pinning it on first use."""
    return pin_process_rev()


def server_is_stale() -> bool:
    """Whether the on-disk framework has moved since this process started.

    ``True`` means every module already imported here is the OLD code, so an
    MCP call cannot exercise the fix and its result must not be trusted as
    corrected output.

    Conservative in the direction that matters: with no revision available on
    either side (a wheel install, no git) this returns ``False`` rather than
    declaring a permanent stale state nobody can clear. The `tool-debugger`
    agent still routes its re-run through the CLI regardless, so correctness
    does not rest on this being detectable.
    """
    mine, disk = process_rev(), framework_rev()
    return bool(mine and disk and mine != disk)


class NoCliRerun(ValueError):
    """*tool* cannot be re-run from a defect record alone.

    Either it has no CLI subcommand (an MCP session control), or its subcommand
    needs an input the record does not carry (`pack_bridge` needs the pack name,
    `add_finding` the finding). The message says which, and what to run by hand.
    """


def rerun_command(tool: str, repo: str, output_dir: str | None = None) -> list[str]:
    """The argv that re-runs *tool* against current on-disk source. Pure.

    A fresh interpreter, so the fix is actually loaded. *tool* is the MCP
    snake_case name. The CLI spelling and argv shape come from the generated
    ``phase_surface.RERUN_SHAPE``, read off the live parser: the old rule — the
    same name in dash-case, repo positional — exited 2 with ``invalid choice``
    for every tool named differently on the CLI (`known_exploit_matching` is
    `known-exploits`, `export_sarif` is `sarif`), and for `pack_bridge`, whose
    repo goes in ``--program``. That is the one path CLAUDE.md requires for
    re-running a mid-run fix, so a wrong argv there leaves the fix unverifiable.

    A name the table does not know (a pack subcommand, say) keeps the dash-case
    rule. Raises :class:`NoCliRerun` rather than return an argv that cannot run.
    """
    from audit_core.phase_surface import RERUN_SHAPE

    name = str(tool or "").strip()
    shape = RERUN_SHAPE.get(name)
    if shape is None:
        argv = ["python", "-m", "audit_core.cli", name.replace("_", "-"), str(repo)]
        if output_dir:
            argv += ["--output-dir", str(output_dir)]
        return argv
    cli, slot, takes_output_dir, needs = shape
    if not cli:
        raise NoCliRerun(
            f"{name} has no CLI subcommand (it is MCP-only), so it cannot be "
            f"re-run in a fresh interpreter; restart the MCP server and call it "
            f"again there")
    if needs:
        raise NoCliRerun(
            f"`{cli}` needs {', '.join(needs)} as well as the repo, and a defect "
            f"record does not carry them; re-run it by hand as "
            f"`python -m audit_core.cli {cli} …` (see `{cli} --help`)")
    argv = ["python", "-m", "audit_core.cli", cli]
    if slot == "positional":
        argv.append(str(repo))
    elif slot == "output":
        # `validate` / `sarif` take the output root as an optional positional
        # whose default is cwd-relative, so name it even when the caller did
        # not: the default root for *repo*, same rule every other tool uses.
        from audit_core.output_location import default_output_dir

        argv.append(str(output_dir or default_output_dir(Path(repo))))
        return argv
    elif slot.startswith("--"):
        argv += [slot, str(repo)]
    if output_dir and takes_output_dir:
        argv += ["--output-dir", str(output_dir)]
    return argv


def load_defects(output_dir: Path | str | None) -> dict:
    """The defect record, or an empty one. Never raises."""
    empty: dict = {"defects": []}
    if output_dir is None:
        return empty
    try:
        data = json.loads(defects_path(output_dir).read_text(errors="replace"))
    except (OSError, ValueError):
        return empty
    if not isinstance(data, dict) or not isinstance(data.get("defects"), list):
        return empty
    return data


def record_defect(
    output_dir: Path | str,
    defect: ToolDefect,
) -> dict:
    """Append *defect* to the run's record, under the shared artifact lock.

    Locked for the same reason the phase ledger is: phase 4 dispatches its lanes
    in parallel, and two lanes hitting two different tool defects must not lose
    one of the records.
    """
    from audit_core.filelock import artifact_lock

    path = defects_path(output_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    with artifact_lock(path):
        data = load_defects(output_dir)
        rows = list(data.get("defects") or [])
        rows.append(defect.to_dict())
        data["defects"] = rows
        path.write_text(json.dumps(data, indent=2) + "\n")
    return data


#: The only fields :func:`update_rerun` may write. Everything else in a row --
#: the tool, the symptom, the diagnosis, the verdict, the files changed, the two
#: framework revisions, who reported it and when -- is the EVIDENCE, and an
#: update path that could rewrite it would let a run edit its own history. The
#: re-run outcome is the one thing that is genuinely not known yet at the moment
#: the row is written. (#3689)
_UPDATABLE = ("rerun", "rerunVia", "rerunAt", "rerunEvidence")


def update_rerun(
    output_dir: Path | str,
    index: int,
    *,
    rerun: str,
    rerun_via: str = "",
    at: str = "",
    evidence: str = "",
) -> dict:
    """Close out row *index*'s re-run in place. Returns the updated row.

    The record was append-only, and that made `validate`'s "fixed and never
    re-run" error unclearable. The workflow that produces it is the normal one:
    `record_tool_defect` is what HANDS BACK the `rerunCommand`, so an agent that
    records the fix and then runs that command has a row saying `not-rerun`
    about a re-run that has since happened. With no update path the only two
    responses were to record the defect a SECOND time -- which is what the
    phase-6 agent hit, 23 rows becoming 24, one fix counted twice -- or to
    hand-edit the JSON, which is the thing this whole module exists to make
    unnecessary. A gate that can be tripped and not cleared stops being read as
    a signal. (#3689)

    Narrow on purpose: only :data:`_UPDATABLE` moves, so the row's evidence is
    still immutable and no update can turn a `target-property` into a
    `framework-defect` or invent a `filesChanged`. *index* is the 0-based
    position `validate` already names in its message (`defects[16]`), so the
    handle is the one the operator is reading.

    Raises ``IndexError`` for a row that does not exist and ``ValueError`` for a
    rerun state outside :data:`RERUN_STATES` -- both refusals, never an append,
    because an update that silently becomes an append is the duplicate again.
    """
    from audit_core.filelock import artifact_lock
    from audit_core.phase_closure import _now

    if rerun not in RERUN_STATES:
        raise ValueError(
            f"unknown rerun state {rerun!r}. Accepted: {', '.join(sorted(RERUN_STATES))}")

    path = defects_path(output_dir)
    with artifact_lock(path):
        data = load_defects(output_dir)
        rows = list(data.get("defects") or [])
        if not -len(rows) <= index < len(rows):
            raise IndexError(
                f"defects[{index}] does not exist; the record holds {len(rows)} row(s)")
        if not isinstance(rows[index], dict):
            raise ValueError(f"defects[{index}] is not a defect row")
        row = dict(rows[index])
        row["rerun"] = rerun
        if rerun_via:
            row["rerunVia"] = rerun_via
        row["rerunAt"] = at or _now()
        if evidence:
            row["rerunEvidence"] = evidence
        rows[index] = row
        data["defects"] = rows
        path.write_text(json.dumps(data, indent=2) + "\n")
    return row


def validation_issues(output_dir: Path | str) -> list[tuple[str, str]]:
    """``(severity, message)`` for everything wrong with the defect record.

    Three checks, each one a way a mid-run fix can leave the audit worse than it
    found it:

    1. **A fix that was never re-run.** The corrected tool's old artifact is
       still on disk. That is the whole point of fixing it mid-run rather than
       filing an issue, and skipping it leaves a run that carries the fix in its
       source and the bug in its output.
    2. **A fix that did not work.** `rerun: "still-wrong"` is an honest record
       and an unfinished job; the phase cannot close on it.
    3. **An invalidated artifact nobody regenerated.** Everything downstream of
       the defective tool read its wrong output.

    Plus the internal contradictions: a `framework-defect` with no files
    changed, a non-defect verdict that changed files anyway, and any verdict
    or rerun state outside the vocabulary.
    """
    out: list[tuple[str, str]] = []
    for i, row in enumerate(load_defects(output_dir).get("defects") or []):
        if not isinstance(row, dict):
            continue
        where = f"defects[{i}] ({row.get('tool') or 'unnamed tool'})"
        verdict = str(row.get("verdict") or "")
        rerun = str(row.get("rerun") or "")
        changed = [str(f) for f in (row.get("filesChanged") or [])]

        if verdict not in VERDICTS:
            out.append(("error", f"{where}: unknown verdict {verdict!r}. "
                                 f"Accepted: {', '.join(sorted(VERDICTS))}"))
        if rerun not in RERUN_STATES:
            out.append(("error", f"{where}: unknown rerun state {rerun!r}. "
                                 f"Accepted: {', '.join(sorted(RERUN_STATES))}"))

        if verdict == "framework-defect":
            if not changed:
                out.append((
                    "error",
                    f"{where}: recorded as a framework defect but changed no "
                    f"source file. Either the fix is missing, or the verdict "
                    f"is wrong and this is a target-property / unreproducible "
                    f"report",
                ))
            if not str(row.get("regressionTest") or "").strip():
                out.append((
                    "warning",
                    f"{where}: fixed with no regression test named. The next "
                    f"refactor will undo it and nothing will notice",
                ))
            if rerun == "not-rerun":
                out.append((
                    "error",
                    f"{where}: the tool was fixed and never re-run, so its "
                    f"artifact on disk is still the one the bug produced. "
                    f"Re-run it, or the fix exists only in the source",
                ))
            if rerun == "still-wrong":
                out.append((
                    "error",
                    f"{where}: re-run after the fix and STILL wrong. The "
                    f"diagnosis did not hold; this tool's output is not usable",
                ))
            # The re-run has to have executed the NEW code. An MCP call inside
            # the server that was already running re-ran the defect and wrote
            # an artifact that looks corrected because the source is.
            if rerun == "clean" and str(row.get("rerunVia") or "") == "mcp" \
                    and row.get("serverRestartRequired"):
                out.append((
                    "error",
                    f"{where}: re-run through MCP while the server was still "
                    f"running the pre-fix modules, so the re-run exercised the "
                    f"DEFECT, not the fix. Re-run via the CLI (a fresh "
                    f"interpreter) or restart the server first",
                ))
            if row.get("serverRestartRequired"):
                out.append((
                    "warning",
                    f"{where}: the MCP server was running when this fix landed "
                    f"and holds the pre-fix modules for every OTHER tool too. "
                    f"Restart it before the next MCP call, or later phases run "
                    f"on code this repo no longer contains",
                ))
            for art in (row.get("artifactsInvalidated") or []):
                p = Path(output_dir) / str(art)
                if p.exists():
                    continue
                out.append((
                    "warning",
                    f"{where}: {art} was invalidated by the fix and is not on "
                    f"disk. Regenerate it, or say why the run does not need it",
                ))
        elif changed:
            out.append((
                "error",
                f"{where}: verdict is {verdict!r}, which is not a framework defect, "
                f"yet {len(changed)} source file(s) were changed. A tool that "
                f"was RIGHT must not be edited to make an agent's expectation "
                f"come true; that is how a zero-false-positive detector gets "
                f"loosened into noise",
            ))
    return out


def coverage_note(output_dir: Path | str | None) -> str:
    """The one sentence the report owes its reader, or ``""``. (Phase 8)

    An audit whose tooling changed while it ran is a fact about the audit, so
    it belongs in `coverageLimitations` rather than only in a side file.
    """
    rows = [r for r in (load_defects(output_dir).get("defects") or [])
            if isinstance(r, dict)]
    fixed = [r for r in rows if r.get("verdict") == "framework-defect"]
    if not fixed:
        return ""
    tools = sorted({str(r.get("tool") or "?") for r in fixed})
    revs = sorted({str(r.get("revBefore") or "") for r in fixed} |
                  {str(r.get("revAfter") or "") for r in fixed} - {""})
    note = (
        f"{len(fixed)} framework defect(s) were found and fixed DURING this "
        f"audit ({', '.join(tools)}), so its artifacts were produced by more "
        f"than one version of audit-core"
    )
    if revs:
        note += f" ({', '.join(revs)})"
    stale = [r for r in fixed if r.get("rerun") != "clean"]
    if stale:
        note += (
            f". {len(stale)} of them was not re-run clean, so that tool's "
            f"output is still the one the defect produced"
        )
    return note + ". See tool-defects.json"
