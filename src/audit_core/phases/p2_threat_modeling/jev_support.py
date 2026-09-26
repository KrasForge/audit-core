"""Shared Jev plumbing for the Phase-2 consumers, rows 2.1 to 2.15. (#3714)

Every Phase-2 producer that asks the typed-decision model needs the same four
things, and getting any of them subtly different per module is how two
consumers end up disagreeing about the same answer:

* the audit-output ROOT to open the session on, so ``jev-decisions.json`` lands
  beside the phase directories and not inside ``p2_threat_modeling/``;
* the provisional thresholds (``docs/jev-integration.md`` §2.7);
* the function bodies a question is asked over, found from what p1 recorded
  (an actor power ``fn (file)``, a bare entry-point name);
* the provenance stamp a record carries beside the value the answer fed.

Nothing here decides anything. The consumers keep their functional-core /
imperative-shell split: the shell (the ``run_*`` that has ``repo`` and
``output_dir``) asks, the pure core takes the answers as plain inputs.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from audit_core import jev
from audit_core.jev import JevAnswer
from audit_core.jev_state import function_state, functions

#: Confidence a Choice must clear to replace a keyword label. Provisional
#: default until measured on bugbench (docs/jev-integration.md §2.7); below it
#: the heuristic label stands and the answer is only recorded.
P2_CHOICE_THRESHOLD = jev.DEFAULT_CHOICE_CONFIDENCE

#: P(true) a Noul must clear to count as "holds" in a Phase-2 filter or
#: selection. Provisional default until measured on bugbench (§2.7 item 1
#: measures τ ∈ {0.3, 0.5, 0.7} for the p3 Noul; p2 inherits the midpoint).
P2_NOUL_THRESHOLD = 0.5

#: Function bodies per state. A boundary crossed by forty setters is still one
#: request; the cap keeps it well under ``STATE_CAP_CHARS`` and the functions
#: kept are the first ones in p1's own order, so the state is deterministic.
MAX_BODIES = 8
_BODY_CHARS = 60_000

_SOURCE_SUFFIXES = (".sol", ".vy", ".rs", ".cairo", ".move")
_SKIP_DIRS = ("node_modules", "/lib/", "/test/", "/tests/", "/mock", "/script/", "/out/")


def audit_root(output_dir: Path | str | None) -> Path | None:
    """The audit-output root for *output_dir* (the parent of ``p2_*``)."""
    if output_dir is None:
        return None
    p = Path(output_dir)
    return p.parent if p.name.startswith("p2_") else p


def session(output_dir: Path | str | None) -> jev.JevSession:
    """A Phase-2 Jev session on the audit-output root."""
    return jev.session(audit_root(output_dir), phase="p2")


def stamp(answer: JevAnswer, heuristic: Any, **extra: Any) -> dict:
    """The provenance a record keeps for one field the answer fed."""
    return {"heuristicValue": heuristic, **extra, **answer.provenance()}


def noul_holds(answer: JevAnswer | None) -> bool | None:
    """A Noul read at the Phase-2 threshold, or ``None`` when not answered."""
    if answer is None:
        return None
    return answer.holds(P2_NOUL_THRESHOLD)


def merge_suppressed(existing_tm: dict | None, kind: str, rows: list[dict]) -> dict:
    """``jevSuppressed`` with *kind* replaced by this producer's *rows*.

    Several producers write ``jevSuppressed`` and the CLI merge replaces the
    whole key, so each producer carries the others' kinds forward and owns
    only its own.
    """
    prior = (existing_tm or {}).get("jevSuppressed")
    out = dict(prior) if isinstance(prior, dict) else {}
    out.pop(kind, None)
    if rows:
        out[kind] = rows
    return out


# ── locating function bodies ────────────────────────────────────────────────

_POWER_RE = re.compile(r"^\s*(?P<fn>[\w$]+)\s*\((?P<file>[^()]+)\)\s*$")


def parse_power(power: str) -> tuple[str, str] | None:
    """``"setFee (contracts/Vault.sol)"`` → ``("setFee", "contracts/Vault.sol")``."""
    m = _POWER_RE.match(str(power or ""))
    if not m:
        return None
    return m.group("fn"), m.group("file").strip()


def source_files(repo: Path | str | None) -> list[str]:
    """In-tree source files, relative to *repo*, tests and vendored code excluded."""
    if repo is None:
        return []
    root = Path(repo)
    if not root.is_dir():
        return []
    out = []
    for p in sorted(root.rglob("*")):
        if p.suffix not in _SOURCE_SUFFIXES or not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        low = f"/{rel.lower()}"
        if any(s in low for s in _SKIP_DIRS) or low.endswith((".t.sol", ".s.sol")):
            continue
        out.append(rel)
    return out


class FunctionIndex:
    """Function name → the files that declare a body for it. Built once per run."""

    def __init__(self, repo: Path | str | None, files: list[str] | None = None) -> None:
        self.repo = repo
        self._by_name: dict[str, list[str]] = {}
        for rel in files if files is not None else source_files(repo):
            try:
                text = (Path(repo) / rel).read_text(encoding="utf-8", errors="replace")  # type: ignore[arg-type]
            except (OSError, TypeError):
                continue
            for fn in functions(text):
                files_for = self._by_name.setdefault(fn["name"], [])
                if rel not in files_for:
                    files_for.append(rel)

    def locate(self, entry: str) -> tuple[str, str] | None:
        """``(file, name)`` for an entry point written ``fn``, ``C.fn`` or ``fn(args)``.

        Only an unambiguous name resolves: a name declared in two files would
        send the model one of them at random, so it gets no state instead.
        """
        name = str(entry or "").split("(")[0].strip()
        contract = ""
        if "." in name:
            contract, name = name.rsplit(".", 1)
        files = self._by_name.get(name) or []
        if contract:
            narrowed = [f for f in files if Path(f).stem == contract]
            files = narrowed or files
        if len(files) != 1:
            return None
        return files[0], name


def bodies(repo: Path | str | None, pairs: list[tuple[str, str]]) -> list[dict]:
    """The bodies of up to :data:`MAX_BODIES` ``(file, function)`` pairs.

    Unreadable or unresolved pairs are left out; a pair list that resolves
    to nothing gives ``[]`` and the caller asks over the record alone.
    """
    out: list[dict] = []
    used = 0
    seen: set[tuple[str, str]] = set()
    for file, fn in pairs:
        if len(out) >= MAX_BODIES or (file, fn) in seen:
            continue
        seen.add((file, fn))
        st = function_state(repo, file, fn)
        if st.get("skippedReason") or not st.get("function"):
            continue
        body = str(st["function"])
        if used + len(body) > _BODY_CHARS:
            continue
        used += len(body)
        out.append({"file": st.get("file", file), "name": st.get("name", fn), "function": body})
    return out


def actor_power_pairs(actor: dict) -> list[tuple[str, str]]:
    """``(file, function)`` for every power p1 attributed to *actor*."""
    out = []
    for power in actor.get("powers") or []:
        parsed = parse_power(str(power))
        if parsed:
            out.append((parsed[1], parsed[0]))
    return out


def boundary_pairs(boundary: dict, actors: dict | None) -> list[tuple[str, str]]:
    """The functions that cross *boundary*, from what p1 recorded.

    An actor-derived boundary names its actor in ``validation``
    (``"Actor: owner"``), and that actor's powers are the functions that cross
    it. Other boundaries have no recorded crossing functions and get ``[]``.
    """
    names = re.findall(r"Actor:\s*([^;]+)", str(boundary.get("validation") or ""))
    wanted = {n.strip().lower() for n in names if n.strip()}
    if not wanted:
        return []
    pairs: list[tuple[str, str]] = []
    for actor in (actors or {}).get("actors") or []:
        if isinstance(actor, dict) and str(actor.get("name") or "").strip().lower() in wanted:
            pairs.extend(actor_power_pairs(actor))
    return pairs


def boundary_record(boundary: dict) -> dict:
    """The boundary fields a question reads, without any earlier model stamp."""
    return {k: boundary.get(k) for k in ("name", "crossingData", "validation",
                                         "assumptions", "riskLevel") if boundary.get(k)}
