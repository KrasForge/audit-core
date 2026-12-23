"""Packaged Datalog rulesets for the logic-programming layer (#1984).

Rulesets are ``.dl`` text files kept beside this module so they are editable data
(a human can read and diff the taxonomy → invariant mapping) rather than Python
control flow. Load one by stem with :func:`load`.
"""

from __future__ import annotations

from importlib import resources

__all__ = ["load", "names"]


def load(name: str) -> str:
    """Return the source text of the packaged ruleset ``<name>.dl``."""
    stem = name[:-3] if name.endswith(".dl") else name
    return (resources.files("audit_core.logic.rules") / f"{stem}.dl").read_text()


def names() -> list[str]:
    """The stem of every packaged ruleset."""
    folder = resources.files("audit_core.logic.rules")
    return sorted(f.name[:-3] for f in folder.iterdir() if f.name.endswith(".dl"))
