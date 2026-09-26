"""Shared plumbing for the Phase 4 typed-decision (Jev) consumers. (#3716)

Every Phase 4 consumer of :mod:`audit_core.jev` needs the same few things, and
each is a place a consumer could quietly break the contract of
``docs/jev-integration.md`` §2:

* **the audit-output root.** The p4 ``run_*`` shells are handed the phase
  directory (``…/p4_manual_review``), but ``jev-decisions.json`` and the cache
  live at the root, beside every other phase's decisions. A session opened on
  the phase directory would split the record in two and break the cross-phase
  cache that makes a shared question (2.16 / 4.16, 2.30 / 4.21) one decision.
* **one provenance shape.** A model answer that fed a field is recorded as
  ``row["jev"][<field>] = {jevDecisionId, jevProbability, jevConfidence,
  heuristicValue}`` beside the field, so the heuristic it replaced (or kept) is
  never lost and ``validate`` resolves every id. The same shape the Phase 2
  consumers use, so a reader learns it once.
* **no change without a model.** Every helper here only ever ADDS keys, and
  only when an answer exists. With ``TYPESAFE_API_KEY`` unset no helper is
  reached, so the artefact is byte-identical to what it was before Jev.

Nothing here asks a question; the consumers do, inside their shells.
"""

from __future__ import annotations

import re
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


def land(row: dict, name: str, answer: JevAnswer, value: Any, *, applied: bool,
         heuristic: Any = _NO_HEURISTIC) -> None:
    """Record *answer* under ``row["jev"][name]``; write *value* only if *applied*.

    The heuristic defaults to ``row[name]`` as it stands before the write, so
    the value the model replaced is always kept beside it. An answer that did
    not clear its threshold is still recorded (it is on the record in
    ``jev-decisions.json`` either way) with ``applied: false``, which is what
    lets a bench sweep re-read it at another threshold.
    """
    h = row.get(name) if heuristic is _NO_HEURISTIC else heuristic
    row.setdefault("jev", {})[name] = stamp(answer, h, value=value, applied=bool(applied))
    if applied:
        row[name] = value


def tri_state(answer: JevAnswer, threshold: float) -> bool | None:
    """A Noul read at *threshold*: ``True`` / ``False`` / ``None`` (undecided).

    ``True`` at or above *threshold*, ``False`` at or below ``1 - threshold``,
    ``None`` between them. A caller that overrides a heuristic boolean does so
    only on a decided answer, so an unsure model never flips a label. (§2.4)
    """
    p = float(answer.value)
    if p >= threshold:
        return True
    if p <= 1.0 - threshold:
        return False
    return None


def askable(state: Any) -> bool:
    """A state carrying a ``skippedReason`` is not asked about (jev_questions)."""
    return isinstance(state, dict) and not state.get("skippedReason")


def record_skips(result: dict, reasons: list[str]) -> None:
    """Put the distinct per-item skip reasons on the artefact, when there are any.

    Called only on the path where the model was enabled, so a no-key run never
    gains the key. The reader needs to tell "the model ran and agreed with the
    heuristic" apart from "the model never saw this item".
    """
    uniq = sorted({r for r in reasons if r})
    if uniq:
        result["jevSkippedReasons"] = uniq


def level_label(answer: JevAnswer, levels: tuple[str, ...] | list[str]) -> str:
    """A Score answer read as its most probable rung's label."""
    idx = answer.level()
    idx = max(0, min(idx, len(levels) - 1))
    return str(levels[idx])


# ── resolving a code label to a function body ───────────────────────────────


def _bare(name: str) -> str:
    """``Vault.withdraw(uint256)`` → ``withdraw``."""
    return str(name or "").split("(", 1)[0].strip().rsplit(".", 1)[-1].strip()


class SourceIndex:
    """Where each in-scope function and contract lives, built once per run.

    Phase 4 artefacts name code as ``Contract.fn``, ``fn(uint256)``, a contract
    name or ``file.sol:line`` — never as the body a typed question has to be
    asked over. This resolves the label once, over the in-scope Solidity set, so
    a function in a test or a vendored library is never the body asked about.
    Never raises: an unreadable tree resolves nothing.
    """

    def __init__(self, repo: Path | str | None) -> None:
        self.repo = Path(repo) if repo is not None else None
        self._rows: list[dict] | None = None

    def rows(self) -> list[dict]:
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
                out.append({"file": str(rel).replace("\\", "/"),
                            "contract": c["name"] if c else "",
                            "name": fn["name"], "line": fn["line"], "kind": fn["kind"]})
        return out

    def locate(self, label: str) -> tuple[str, int] | None:
        """``(file, line)`` of the function *label* names, or ``None``."""
        text = str(label or "").strip()
        if not text:
            return None
        m = re.match(r"^(.+?\.(?:sol|vy)):(\d+)", text)
        if m:
            return m.group(1), int(m.group(2))
        head = text.split("(", 1)[0].strip()
        contract = head.rsplit(".", 1)[0] if "." in head else ""
        name = _bare(head)
        if not re.fullmatch(r"\w+", name or ""):
            return None
        rows = [r for r in self.rows() if r["name"] == name]
        if contract:
            rows = [r for r in rows if r["contract"] == contract] or rows
        return (rows[0]["file"], rows[0]["line"]) if rows else None

    def contract(self, name: str) -> tuple[str, int] | None:
        """``(file, first function line)`` of contract *name*, or ``None``."""
        base = str(name or "").replace("\\", "/").rsplit("/", 1)[-1]
        base = base[:-4] if base.endswith(".sol") else base
        for r in self.rows():
            if r["contract"] == base:
                return r["file"], r["line"]
        return None


def code_state(repo: Path | str | None, index: SourceIndex, label: str) -> dict:
    """A function state for a function label, else a contract-skeleton state."""
    from audit_core.jev_state import function_state

    loc = index.locate(label)
    if loc is not None:
        return function_state(repo, loc[0], loc[1])
    con = index.contract(label)
    if con is not None:
        st = function_state(repo, con[0], con[1])
        if askable(st):
            ctx = st.get("contract_context") or {}
            return {"file": st.get("file"), "contract": ctx.get("contract"),
                    "contract_context": ctx}
        return st
    return {"function": "", "skippedReason": (
        f"Jev state not built. No in-scope function or contract for {label!r}.")}


__all__ = ["SourceIndex", "askable", "code_state", "land", "level_label", "output_root",
           "record_skips", "stamp", "tri_state"]
