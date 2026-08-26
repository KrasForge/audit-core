"""Shared helpers for the Circom checks."""

from __future__ import annotations

import re

from audit_core.circom.circuit import Template

#: A constraint: `===`, `<==` or `==>`. NOT `<--` / `-->`, which assign the
#: witness without emitting a constraint — the distinction the whole pack turns
#: on. `===` is matched first so `<==` cannot swallow its tail.
CONSTRAINT_RE = re.compile(r"===|<==|==>")

#: A witness-only assignment.
ASSIGN_RE = re.compile(r"<--|-->")


def constrains(body: str, name: str) -> bool:
    """Whether *body* contains a constraint statement mentioning *name*.

    Deliberately statement-scoped rather than expression-precise: a check here
    is a cheap pre-filter in front of a human, and claiming a signal is
    unconstrained because a dataflow subtlety was missed costs an auditor more
    than the finding is worth. A statement that both constrains and mentions the
    signal is treated as constraining it.
    """
    word = re.compile(rf"\b{re.escape(name)}\b")
    for stmt in body.split(";"):
        if CONSTRAINT_RE.search(stmt) and word.search(stmt):
            return True
    return False


def line_in_template(tmpl: Template, offset_in_body: int) -> int:
    """1-indexed file line for *offset_in_body* inside *tmpl*'s body."""
    return tmpl.line + tmpl.body.count("\n", 0, offset_in_body)
