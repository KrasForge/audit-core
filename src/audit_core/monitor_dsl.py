"""Monitoring DSL / event-pattern IR — temporal patterns over the on-chain event stream (#2110).

Phase 10 is inherently a stream problem: on-chain events (transfers, oracle
updates, borrows, role grants, TVL deltas) form an unbounded stream, and
monitoring is "detect a dangerous *pattern* over it and alert." Today
``monitor_scaffold`` / ``monitoring_setup`` emit monitor *definitions*; there is no
declarative surface to say *what* to watch as a temporal pattern.

This is I1 — the foundation the I-group builds on: a small complex-event-processing
(CEP) IR with **sequence**, **window**, **correlation**, and **aggregate**
operators over typed on-chain events, plus a pure-Python parser. A monitoring
invariant is the same kind of object as a p2 invariant or an H-track temporal
property (#2108) — a property checked at runtime instead of offline.

The IR is the substrate ``monitor_compile`` (#2114) lowers to Forta / Defender /
Tenderly, and the target that invariant-lowering (#2115) and exploit-scenario
lowering (#2116) build. It is complementary to
:mod:`audit_core.specir_monitor`, which lowers a *single-state* invariant to a
predicate over on-chain reads; this expresses *temporal* patterns across the
event sequence that a per-block predicate cannot.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Comparison operators allowed in event constraints and aggregate thresholds.
_OPS = ("<=", ">=", "==", "!=", "<", ">")
_AGG_FUNCS = ("sum", "count", "avg", "max", "min")


# ---------------------------------------------------------------------------
# Leaf terms
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Constraint:
    """A field predicate on an event, e.g. ``amount > 1000`` or ``to == victim``.

    ``value`` is a literal (number / address / quoted string) or the name of a
    correlation *binding* introduced by a :class:`Correlation` — the parser does
    not distinguish; the compiler resolves bindings by name.
    """

    field: str
    op: str
    value: str

    def to_dict(self) -> dict:
        return {"field": self.field, "op": self.op, "value": self.value}

    def __str__(self) -> str:
        return f"{self.field} {self.op} {self.value}"


@dataclass(frozen=True, slots=True)
class Window:
    """A temporal window: *amount* blocks or seconds."""

    amount: int
    unit: str = "blocks"  # blocks | seconds

    def to_dict(self) -> dict:
        return {"amount": self.amount, "unit": self.unit}

    def __str__(self) -> str:
        return f"WITHIN {self.amount} {self.unit}"


# ---------------------------------------------------------------------------
# Pattern nodes (the CEP algebra)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class EventMatch:
    """A single typed on-chain event with optional field constraints."""

    event: str
    constraints: tuple[Constraint, ...] = ()

    def event_names(self) -> list[str]:
        return [self.event]

    def to_dict(self) -> dict:
        return {"kind": "event", "event": self.event,
                "constraints": [c.to_dict() for c in self.constraints]}

    def __str__(self) -> str:
        if self.constraints:
            return f"{self.event}(" + ", ".join(str(c) for c in self.constraints) + ")"
        return self.event


@dataclass(frozen=True, slots=True)
class Sequence:
    """An ordered sequence of sub-patterns (``A -> B -> C``), within an optional window."""

    steps: tuple[Pattern, ...]
    window: Window | None = None

    def event_names(self) -> list[str]:
        out: list[str] = []
        for s in self.steps:
            out.extend(s.event_names())
        return out

    def to_dict(self) -> dict:
        d: dict = {"kind": "sequence", "steps": [s.to_dict() for s in self.steps]}
        if self.window is not None:
            d["window"] = self.window.to_dict()
        return d

    def __str__(self) -> str:
        body = " -> ".join(str(s) for s in self.steps)
        return f"{body} {self.window}" if self.window else body


@dataclass(frozen=True, slots=True)
class Aggregate:
    """A windowed aggregate over one event, e.g. ``SUM(Transfer.amount) > 1e6 WITHIN 50 blocks``."""

    event: str
    func: str  # sum | count | avg | max | min
    op: str
    threshold: str
    field: str = "*"  # aggregated field; "*" for COUNT
    window: Window | None = None

    def event_names(self) -> list[str]:
        return [self.event]

    def to_dict(self) -> dict:
        d: dict = {"kind": "aggregate", "event": self.event, "func": self.func,
                   "field": self.field, "op": self.op, "threshold": self.threshold}
        if self.window is not None:
            d["window"] = self.window.to_dict()
        return d

    def __str__(self) -> str:
        arg = self.event if self.field == "*" else f"{self.event}.{self.field}"
        s = f"{self.func.upper()}({arg}) {self.op} {self.threshold}"
        return f"{s} {self.window}" if self.window else s


@dataclass(frozen=True, slots=True)
class Correlation:
    """A pattern whose events must agree on the *keys* (a shared victim / token / id)."""

    body: Pattern
    keys: tuple[str, ...]

    def event_names(self) -> list[str]:
        return self.body.event_names()

    def to_dict(self) -> dict:
        return {"kind": "correlation", "keys": list(self.keys), "body": self.body.to_dict()}

    def __str__(self) -> str:
        return f"{self.body} WHERE {', '.join(self.keys)}"


Pattern = EventMatch | Sequence | Aggregate | Correlation


# ---------------------------------------------------------------------------
# Top-level monitor pattern (carries provenance)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class EventPattern:
    """A named monitoring pattern with severity and provenance.

    ``provenance`` cites what the monitor enforces — an invariant (#2115), a
    finding, or a model-check counterexample (#2116) — so a compiled monitor
    traces back to the audited property it came from.
    """

    name: str
    body: Pattern
    severity: str = "high"
    description: str = ""
    provenance: dict = field(default_factory=dict)

    def event_names(self) -> list[str]:
        # De-duplicated, order-preserving.
        seen: dict[str, None] = {}
        for n in self.body.event_names():
            seen.setdefault(n, None)
        return list(seen)

    def to_dict(self) -> dict:
        d: dict = {
            "name": self.name,
            "severity": self.severity,
            "description": self.description,
            "events": self.event_names(),
            "body": self.body.to_dict(),
        }
        if self.provenance:
            d["provenance"] = dict(self.provenance)
        return d

    def __str__(self) -> str:
        return f"PATTERN {self.name}: {self.body}"


# ---------------------------------------------------------------------------
# Builder helpers (the programmatic surface #2115 / #2116 target)
# ---------------------------------------------------------------------------


def c(field_: str, op: str, value: object) -> Constraint:
    """A constraint; validates the operator."""
    if op not in _OPS:
        raise ValueError(f"unknown operator {op!r} (expected one of {_OPS})")
    return Constraint(field_, op, str(value))


def event(name: str, *constraints: Constraint) -> EventMatch:
    return EventMatch(name, tuple(constraints))


def _as_window(within: Window | tuple[int, str] | int | None) -> Window | None:
    if within is None or isinstance(within, Window):
        return within
    if isinstance(within, int):
        return Window(within, "blocks")
    amount, unit = within
    return Window(amount, unit)


def seq(*nodes: Pattern, within: Window | tuple[int, str] | int | None = None) -> Sequence:
    return Sequence(tuple(nodes), _as_window(within))


def agg(
    event_name: str,
    func: str,
    op: str,
    threshold: object,
    *,
    field_: str = "*",
    within: Window | tuple[int, str] | int | None = None,
) -> Aggregate:
    if func.lower() not in _AGG_FUNCS:
        raise ValueError(f"unknown aggregate {func!r} (expected one of {_AGG_FUNCS})")
    if op not in _OPS:
        raise ValueError(f"unknown operator {op!r}")
    return Aggregate(event_name, func.lower(), op, str(threshold), field_, _as_window(within))


def correlate(body: Pattern, *keys: str) -> Correlation:
    return Correlation(body, tuple(keys))


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

_UNIT_MAP = {"block": "blocks", "blocks": "blocks", "second": "seconds",
             "seconds": "seconds", "sec": "seconds", "secs": "seconds", "s": "seconds"}
_WITHIN_RE = re.compile(r"\bWITHIN\s+(\d+)\s+(blocks?|seconds?|secs?|s)\b", re.IGNORECASE)
_AGG_RE = re.compile(
    r"^\s*(SUM|COUNT|AVG|MAX|MIN)\s*\(\s*([\w.]+)\s*\)\s*"
    r"(<=|>=|==|!=|<|>)\s*([\w.]+)\s*$",
    re.IGNORECASE,
)
_EVENT_RE = re.compile(r"^\s*(\w+)\s*(?:\((.*)\))?\s*$")
_CONSTRAINT_RE = re.compile(r"^\s*([\w.]+)\s*(<=|>=|==|!=|<|>)\s*(.+?)\s*$")


def _pop_window(text: str) -> tuple[str, Window | None]:
    m = _WITHIN_RE.search(text)
    if not m:
        return text, None
    unit = _UNIT_MAP[m.group(2).lower()]
    window = Window(int(m.group(1)), unit)
    return (text[: m.start()] + text[m.end():]).strip(), window


def _parse_constraints(inner: str) -> tuple[Constraint, ...]:
    inner = inner.strip()
    if not inner:
        return ()
    out: list[Constraint] = []
    for part in inner.split(","):
        m = _CONSTRAINT_RE.match(part)
        if not m:
            raise ValueError(f"malformed constraint: {part!r}")
        out.append(Constraint(m.group(1), m.group(2), m.group(3)))
    return tuple(out)


def _parse_event(token: str) -> EventMatch:
    m = _EVENT_RE.match(token)
    if not m:
        raise ValueError(f"malformed event: {token!r}")
    return EventMatch(m.group(1), _parse_constraints(m.group(2) or ""))


def _parse_sequence(text: str) -> Pattern:
    text, window = _pop_window(text)
    parts = [p.strip() for p in text.split("->") if p.strip()]
    if not parts:
        raise ValueError("empty pattern")
    events = [_parse_event(p) for p in parts]
    if len(events) == 1 and window is None:
        return events[0]
    return Sequence(tuple(events), window)


def parse(text: str, *, name: str | None = None, severity: str = "high") -> EventPattern:
    """Parse a CEP pattern expression into an :class:`EventPattern`.

    Grammar (one pattern per string)::

        aggregate  := (SUM|COUNT|AVG|MAX|MIN) "(" Event["." field] ")" op value [WITHIN n unit]
        correlated := sequence "WHERE" key ("," key)*
        sequence   := event ("->" event)* [WITHIN n unit]
        event      := Ident [ "(" constraint ("," constraint)* ")" ]

    Examples::

        Borrow -> OracleUpdate -> Liquidate WITHIN 1 blocks
        Transfer(amount > 1000000) WITHIN 10 blocks
        COUNT(Transfer) > 5 WITHIN 100 blocks
        SUM(Transfer.amount) > 1000000 WITHIN 50 blocks
        Borrow -> Liquidate WHERE victim
    """
    raw = text.strip()
    if not raw:
        raise ValueError("empty pattern text")

    # WHERE <keys> — correlation — binds loosest; strip it off first.
    keys: tuple[str, ...] = ()
    mwhere = re.search(r"\bWHERE\b", raw, re.IGNORECASE)
    if mwhere:
        keys = tuple(k.strip() for k in raw[mwhere.end():].split(",") if k.strip())
        raw = raw[: mwhere.start()].strip()

    body_text, window = _pop_window(raw)
    magg = _AGG_RE.match(body_text)
    body: Pattern
    if magg:
        func = magg.group(1).lower()
        ref = magg.group(2)
        ev, _, fld = ref.partition(".")
        body = Aggregate(ev, func, magg.group(3), magg.group(4), fld or "*", window)
    else:
        # Re-attach the window to the sequence text so _parse_sequence owns it.
        body = _parse_sequence(raw if window is None else f"{body_text} {window}")

    if keys:
        body = Correlation(body, keys)

    inferred = name or (body.event_names()[0] if body.event_names() else "pattern")
    return EventPattern(name=inferred, body=body, severity=severity)


def render(pattern: EventPattern) -> str:
    """Render an :class:`EventPattern` back to its canonical DSL text."""
    return str(pattern.body)


# ---------------------------------------------------------------------------
# Rehydration — the inverse ``to_dict`` never had
# ---------------------------------------------------------------------------
#
# Every node serialised itself and nothing could read one back. That is why the
# three modules of this track could never compose: #2115 and #2116 lower an
# invariant / an exploit scenario to an EventPattern, but the moment that
# pattern was written to an artifact it arrived at #2114's compiler as an inert
# dict, and the compiler takes an EventPattern. So the "analysis to runtime
# monitor" chain had no joint, and each module could only ever be called from a
# test that held the objects in memory. Round-tripping the IR through the
# artifact boundary is what makes the chain a chain. (#3367)


def _constraints_from(raw: object) -> tuple[Constraint, ...]:
    out: list[Constraint] = []
    for item in raw if isinstance(raw, list) else ():
        if not isinstance(item, dict):
            raise ValueError(f"malformed constraint: {item!r}")
        out.append(Constraint(
            str(item.get("field", "")), str(item.get("op", "")),
            str(item.get("value", "")),
        ))
    return tuple(out)


def _window_from(raw: object) -> Window | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError(f"malformed window: {raw!r}")
    return Window(int(raw.get("amount", 0)), str(raw.get("unit", "blocks")))


def pattern_from_dict(node: object) -> Pattern:
    """Rebuild a :class:`Pattern` from its :meth:`to_dict` form.

    Raises ``ValueError`` on an unknown or malformed node. That is deliberate:
    a caller must report a pattern it cannot rebuild, with the reason, rather
    than drop it. A monitor that vanishes between the lowering and the compiler
    is a monitor nobody knows is missing.
    """
    if not isinstance(node, dict):
        raise ValueError(f"not a pattern node: {node!r}")
    kind = str(node.get("kind", ""))
    if kind == "event":
        return EventMatch(
            str(node.get("event", "")), _constraints_from(node.get("constraints")),
        )
    if kind == "sequence":
        steps = node.get("steps")
        if not isinstance(steps, list) or not steps:
            raise ValueError("sequence node carries no steps")
        return Sequence(
            tuple(pattern_from_dict(s) for s in steps),
            _window_from(node.get("window")),
        )
    if kind == "aggregate":
        return Aggregate(
            str(node.get("event", "")), str(node.get("func", "")),
            str(node.get("op", "")), str(node.get("threshold", "")),
            str(node.get("field", "*")), _window_from(node.get("window")),
        )
    if kind == "correlation":
        keys = node.get("keys")
        return Correlation(
            pattern_from_dict(node.get("body")),
            tuple(str(k) for k in keys) if isinstance(keys, list) else (),
        )
    raise ValueError(f"unknown pattern node kind: {kind!r}")


def event_pattern_from_dict(data: object) -> EventPattern:
    """Rebuild a whole :class:`EventPattern`, provenance included.

    The provenance is the point: it names the invariant, finding or
    counterexample the monitor came from, so a compiled backend config can still
    cite the audited property after the round trip.
    """
    if not isinstance(data, dict):
        raise ValueError(f"not an event pattern: {data!r}")
    provenance = data.get("provenance")
    return EventPattern(
        name=str(data.get("name", "")),
        body=pattern_from_dict(data.get("body")),
        severity=str(data.get("severity", "high")),
        description=str(data.get("description", "")),
        provenance=dict(provenance) if isinstance(provenance, dict) else {},
    )
