"""Packaged Answer-Set-Programming (ASP / clingo) programs (#2011–#2013).

The Datalog rulesets (``logic/rules/*.dl``) express *derivation* — the deductive
closure of facts. The ASP programs here express *search + optimization*: "find
the sequence / subset that maximises impact", which plain Datalog cannot. They
are a **new capability, not a Datalog backend** (see ``openwiki/architecture/logic-layer.md``), gated
behind graceful degradation — the adapters no-op with a ``skippedReason`` when
``clingo`` is not installed.

Programs are ``.lp`` text files kept beside this module so they are editable data
(a human can read and diff the model) rather than Python string soup. Load one by
stem with :func:`load`.
"""

from __future__ import annotations

from importlib import resources

__all__ = ["load"]


def load(name: str) -> str:
    """Return the source text of the packaged ASP program ``<name>.lp``."""
    stem = name[:-3] if name.endswith(".lp") else name
    return (resources.files("audit_core.logic.asp") / f"{stem}.lp").read_text()
