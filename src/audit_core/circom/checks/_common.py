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


def _signal_word(name: str) -> re.Pattern[str]:
    """*name* as the template's own signal, not a component port.

    A bare ``\\bname\\b`` also matched ``z.out`` and ``n2b.in``, so a
    constraint on a subcomponent's port counted as binding the template's own
    ``out`` / ``in`` (the two commonest signal names), which hid
    under-constrained and public-binding findings. A match preceded by ``.``
    is a port; one followed by ``.`` is a component of that name.
    """
    return re.compile(rf"(?<![.\w]){re.escape(name)}\b(?!\s*\.)")


def constrains(body: str, name: str) -> bool:
    """Whether *body* contains a constraint statement mentioning *name*.

    Deliberately statement-scoped rather than expression-precise: a check here
    is a cheap pre-filter in front of a human, and claiming a signal is
    unconstrained because a dataflow subtlety was missed costs an auditor more
    than the finding is worth. A statement that both constrains and mentions the
    signal is treated as constraining it.
    """
    word = _signal_word(name)
    for stmt in body.split(";"):
        if CONSTRAINT_RE.search(stmt) and word.search(stmt):
            return True
    return False


def line_in_template(tmpl: Template, offset_in_body: int) -> int:
    """1-indexed file line for *offset_in_body* inside *tmpl*'s body."""
    return tmpl.line + tmpl.body.count("\n", 0, offset_in_body)


#: A component instantiation: `c = LessThan(8)`, `lt[i] = LessThan(n)`, or the
#: declaring form `component c = Num2Bits(8)`. Group 1 is the component name,
#: group 2 the template it instantiates. A `var x = f(...)` function call
#: matches too; every caller filters on the template name, so that is harmless.
COMPONENT_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*=\s*([A-Za-z_]\w*)\s*\(")

#: The tail of an expression naming a component's input signal — `lt.in[0]`,
#: `n2b.in`, `lt[i].in[1]` — anchored at the end of a statement's left side.
_COMPONENT_IN_TAIL_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*\.\s*in\b\s*(?:\[[^\]]*\]\s*)*$")
#: The same, anchored at the start of a `==>` right-hand side.
_COMPONENT_IN_HEAD_RE = re.compile(
    r"^\s*([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*\.\s*in\b")


def statements(body: str) -> list[tuple[int, str]]:
    """``(offset, text)`` for every `;`-terminated statement in *body*.

    The offset is where the statement's text starts inside *body*, so a check
    can anchor a finding to the operator it matched rather than to the template
    header. A piece can carry a leading `for (...) {` or `} else {` fragment;
    every caller anchors its match at the operator, so that prefix is harmless.
    """
    out: list[tuple[int, str]] = []
    start = 0
    for i, ch in enumerate(body):
        if ch == ";":
            out.append((start, body[start:i]))
            start = i + 1
    if body[start:].strip():
        out.append((start, body[start:]))
    return out


def mentions(text: str, names: set[str] | list[str]) -> set[str]:
    """The subset of *names* that appear as whole words in *text*."""
    return {n for n in names if _signal_word(n).search(text)}


def component_types(body: str) -> dict[str, str]:
    """Component name → the template it instantiates, for one template body."""
    return {m.group(1): m.group(2) for m in COMPONENT_RE.finditer(body)}


def component_inputs(body: str) -> list[tuple[str, str, int]]:
    """``(component, source_expression, offset)`` for every constraint wiring an
    expression into a component's ``in`` signal.

    Both directions count — `c.in <== x` and `x ==> c.in` — and only the
    constraining operators do: `c.in <-- x` binds nothing, so reading it as a
    wiring would let an unconstrained hand-off pass for a range check.
    """
    out: list[tuple[str, str, int]] = []
    for off, stmt in statements(body):
        if "<==" in stmt:
            lhs, _, rhs = stmt.partition("<==")
            m = _COMPONENT_IN_TAIL_RE.search(lhs)
            if m:
                out.append((m.group(1), rhs, off + len(lhs)))
        elif "==>" in stmt:
            lhs, _, rhs = stmt.partition("==>")
            m = _COMPONENT_IN_HEAD_RE.search(rhs)
            if m:
                out.append((m.group(1), lhs, off + len(lhs)))
    return out


#: The target of a `<--` assignment: the trailing lvalue of the text before the
#: operator — `x`, `out[i]`, or a dotted component signal `c.in[0]`.
_LVALUE_TAIL_RE = re.compile(
    r"([A-Za-z_]\w*(?:\s*\[[^\]]*\])*(?:\s*\.\s*[A-Za-z_]\w*(?:\s*\[[^\]]*\])*)*)\s*$")
#: The target of a `-->` assignment, at the head of the text after it.
_LVALUE_HEAD_RE = re.compile(
    r"^\s*([A-Za-z_]\w*(?:\s*\[[^\]]*\])*(?:\s*\.\s*[A-Za-z_]\w*(?:\s*\[[^\]]*\])*)*)")


def witness_assignments(body: str) -> list[tuple[str, str, int]]:
    """``(target, expression, offset)`` for every `<--` / `-->` in *body*.

    *target* is the raw lvalue (`out[i]`, `c.in`); *offset* points at the
    operator. A declaration-with-assignment (`signal x <-- e`) yields `x`: the
    lvalue regex takes only the trailing name, so the `signal` keyword in front
    of it is never read as the target.
    """
    out: list[tuple[str, str, int]] = []
    for off, stmt in statements(body):
        m = ASSIGN_RE.search(stmt)
        if m is None:
            continue
        before, after = stmt[:m.start()], stmt[m.end():]
        if m.group(0) == "<--":
            t = _LVALUE_TAIL_RE.search(before)
            target, expr = (t.group(1) if t else ""), after
        else:
            t = _LVALUE_HEAD_RE.search(after)
            target, expr = (t.group(1) if t else ""), before
        if target:
            out.append((target, expr, off + m.start()))
    return out


def base_name(lvalue: str) -> str:
    """`out[i]` → `out`; a dotted component signal returns ``""`` because it is
    not a signal of the template being read."""
    if "." in lvalue:
        return ""
    m = re.match(r"\s*([A-Za-z_]\w*)", lvalue)
    return m.group(1) if m else ""
