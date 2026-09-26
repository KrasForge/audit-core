"""Shared plumbing for the Phase 2 Jev consumers, rows 2.16 to 2.30. (#3714)

Every Phase 2 consumer of :mod:`audit_core.jev` needs the same three things,
and each used to be the place a consumer could quietly get the contract wrong:

* **the audit-output root.** The ``run_*`` shells are handed the phase
  directory (``…/p2_threat_modeling``), but ``jev-decisions.json`` and the
  cache live at the root, beside every other phase's decisions. Opening the
  session on the phase directory would split the record in two and break the
  cross-phase cache that makes a shared question one decision.
* **a function body from a queue label.** Phase 2 artefacts name code as
  ``Contract.fn``, ``fn(uint256)`` or ``file.sol:line`` — never as the body a
  typed question has to be asked over. :class:`SourceIndex` resolves the label
  to a file and line once per run, so every consumer reads the same body.
* **one provenance shape.** A model answer that fed a field is recorded as
  ``jev[<field>] = {jevDecisionId, jevProbability, jevConfidence,
  heuristicValue}`` beside the field, so the heuristic it replaced is never
  lost and ``validate`` can resolve every id. (docs/jev-integration.md §2.3)

Nothing here asks a question; the consumers do, inside their shells. The
rows 2.1-2.15 consumers share ``jev_support``; the two modules resolve code
labels differently (this one over the ``sol_scope`` in-scope set, keyed by
contract), which is why they are separate.
"""

from __future__ import annotations

import re
import threading
from pathlib import Path
from typing import Any

from audit_core.jev import JevAnswer

_NO_HEURISTIC = object()


def output_root(output_dir: Path | str | None) -> Path | None:
    """The audit-output root for a phase directory (or the root itself)."""
    if output_dir is None:
        return None
    p = Path(output_dir)
    return p.parent if re.match(r"p\d+[a-z]?_", p.name) else p


def stamp(answer: JevAnswer, heuristic: Any = _NO_HEURISTIC, **extra: Any) -> dict:
    """``answer.provenance()`` plus the heuristic value it sits beside."""
    out: dict[str, Any] = dict(answer.provenance())
    if heuristic is not _NO_HEURISTIC:
        out["heuristicValue"] = heuristic
    out.update(extra)
    return out


def tri_state(answer: JevAnswer, threshold: float) -> bool | str:
    """A Noul read into the three-state claim shape of §2.4.

    ``True`` at or above *threshold*, ``False`` at or below ``1 - threshold``,
    and ``"unknown"`` between them: an unmeasured value never reads as the
    more probable side. Used where a boolean field is load-bearing and a
    confident-looking ``True`` would hide a bug (a replay-protected edge).
    """
    p = float(answer.value)
    if p >= threshold:
        return True
    if p <= 1.0 - threshold:
        return False
    return "unknown"


# ── resolving a code label to a function body ───────────────────────────────

_CONTRACT_DECL_RE = re.compile(
    r"\b(?:abstract\s+contract|contract|interface|library)\s+(\w+)")


def _bare(name: str) -> str:
    """``Vault.withdraw(uint256)`` → ``withdraw``."""
    return str(name or "").split("(", 1)[0].strip().rsplit(".", 1)[-1].strip()


class SourceIndex:
    """Where each in-scope function lives, built lazily once per run.

    Reads the in-scope Solidity set (``sol_scope``), so a function in a test or
    a vendored library is never the body a question about the target is asked
    over. Never raises: an unreadable tree resolves nothing, and a consumer
    then records the item as not asked.
    """

    def __init__(self, repo: Path | str | None) -> None:
        self.repo = Path(repo) if repo is not None else None
        self._rows: list[dict] | None = None
        self._lock = threading.Lock()

    def rows(self) -> list[dict]:
        """``[{file, contract, name, line, kind}]`` for every function with a body."""
        with self._lock:
            if self._rows is None:
                self._rows = self._build()
            return self._rows

    def _build(self) -> list[dict]:
        if self.repo is None or not self.repo.is_dir():
            return []
        from audit_core.jev_state import enclosing_contract, functions
        from audit_core.sol_scope import in_scope_sol_files

        try:
            rels = in_scope_sol_files(self.repo, None)
        except (OSError, ValueError):
            return []
        out: list[dict] = []
        for rel in rels:
            try:
                text = (self.repo / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for fn in functions(text):
                c = enclosing_contract(text, fn["start"])
                out.append({
                    "file": str(rel).replace("\\", "/"),
                    "contract": c["name"] if c else "",
                    "name": fn["name"],
                    "line": fn["line"],
                    "kind": fn["kind"],
                })
        return out

    def contracts(self) -> dict[str, dict]:
        """``{contract: {file, functions: [names]}}``, in discovery order."""
        out: dict[str, dict] = {}
        for r in self.rows():
            if not r["contract"]:
                continue
            c = out.setdefault(r["contract"], {"file": r["file"], "functions": []})
            if r["kind"] == "function" and r["name"] not in c["functions"]:
                c["functions"].append(r["name"])
        return out

    def locate(self, label: str) -> tuple[str, int] | None:
        """``(file, line)`` of the function *label* names, or ``None``.

        Accepts ``Contract.fn``, ``fn``, ``fn(args)``, ``file.sol:line`` and
        ``file.sol#fn``. A bare name that several contracts declare resolves to
        the first in-scope one; a ``Contract.`` qualifier picks exactly.
        """
        text = str(label or "").strip()
        if not text:
            return None
        m = re.match(r"^(.+?\.(?:sol|vy|rs|cairo|move)):(\d+)", text)
        if m:
            return m.group(1), int(m.group(2))
        if "#" in text:
            f, name = text.split("#", 1)
            hit = next((r for r in self.rows() if r["file"] == f and r["name"] == _bare(name)), None)
            return (hit["file"], hit["line"]) if hit else None
        head = text.split("(", 1)[0].strip()
        contract = head.rsplit(".", 1)[0] if "." in head else ""
        name = _bare(head)
        if not re.fullmatch(r"\w+", name or ""):
            return None
        rows = [r for r in self.rows() if r["name"] == name]
        if contract:
            exact = [r for r in rows if r["contract"] == contract]
            rows = exact or rows
        return (rows[0]["file"], rows[0]["line"]) if rows else None


def function_state(repo: Path | str | None, index: SourceIndex, label: str,
                   context: dict[str, Any] | None = None) -> dict:
    """``jev_state.function_state`` for a code label, or a skip dict."""
    from audit_core.jev_state import function_state as _fs

    loc = index.locate(label)
    if loc is None:
        return {"function": "", "skippedReason": (
            f"Jev state not built. No in-scope function body for {label!r}.")}
    return _fs(repo, loc[0], loc[1], context=context)


# ── 2.20: does an expression state its description? ─────────────────────────


def expression_match_request(pairs: list[dict], contracts: dict[str, list[str]] | None = None
                             ) -> tuple[dict, dict]:
    """``(state, questions)``: one Noul per ``{id, description, expression}`` pair.

    Shared by the ``spec_reconstruction`` check and the
    ``apply_invariant_expressions`` step so both ask the identical question.
    A validator only: the model never writes or rewrites an expression. (#3828)
    """
    from audit_core.jev import Noul

    state = {"pairs": [{k: str(p.get(k) or "") for k in ("id", "description", "expression")}
                       for p in pairs],
             "contracts": contracts or {}}
    qs = {f"pair{i}": Noul(
        f"Does expression #{i} state exactly the property description #{i} "
        f"states: the same quantities in the same relation and direction? An "
        f"expression that names the right variables in the wrong relation does "
        f"not; a paraphrase that states the same property does.")
        for i in range(len(pairs))}
    return state, qs


def askable(state: dict) -> bool:
    """A state carrying a ``skippedReason`` is not asked about (jev_questions)."""
    return isinstance(state, dict) and not state.get("skippedReason")


__all__ = ["SourceIndex", "askable", "function_state", "output_root", "stamp",
           "tri_state"]
