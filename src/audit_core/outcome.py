"""``Outcome[T]`` — a first-class Result/Either for the degrade-don't-crash contract (#2045).

The framework's core promise is *"every tool no-ops with a ``skippedReason``
when its binary is absent"*. Today that promise is spelled out **145** times as
an ad-hoc dict key::

    result["skippedReason"] = f"{_BINARY} (Move Prover) not found on PATH"
    return {"skippedReason": f"unsupported chain: {chain}"}

That is an unnamed ``Result[Artifact, SkipReason]`` reinvented per call site.
Three distinct states — *produced*, *skipped*, *failed* — blur together
(``skippedReason=""`` vs a missing key vs a raised exception), there is no
uniform way to ask *"did this produce, skip, or fail?"*, and a caller can
forget to check and treat a skip as an empty real result.

This module names that type once:

* :class:`Produced` — the tool ran and produced an artifact.
* :class:`Skipped` — a precondition was not met (binary absent, unsupported
  input); *not* an error, just nothing to do.
* :class:`Failed` — the tool ran but errored.

``Outcome`` is their union. Each variant carries the same small combinator
surface (:meth:`~Produced.map`, :meth:`~Produced.and_then`,
:meth:`~Produced.unwrap_or`, ``is_produced`` / ``is_skipped`` / ``is_failed``)
so a caller threads a value through without unpacking the union by hand.

**No artifact/schema drift.** :func:`as_artifact` serialises an ``Outcome`` back
to the *existing* on-disk shape — a ``Skipped`` writes ``{"skippedReason": …}``,
a ``Failed`` writes ``{"error": …}``, a ``Produced`` merges its dict payload —
so on-disk JSON, terse-return digests, and schemas stay byte-identical. The
type is an internal discipline; the wire format does not change. :func:`from_dict`
is the inverse, so a round-trip is testable.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Generic, TypeVar, assert_never

T = TypeVar("T")
U = TypeVar("U")

#: The dict key a :class:`Skipped` outcome serialises to — the existing contract.
SKIP_KEY = "skippedReason"
#: The dict key a :class:`Failed` outcome serialises to.
FAIL_KEY = "error"


@dataclass(frozen=True, slots=True)
class Produced(Generic[T]):
    """The tool ran and produced *value*."""

    value: T

    def map(self, fn: Callable[[T], U]) -> Outcome[U]:
        """Transform the produced value, leaving skip/fail untouched."""
        return Produced(fn(self.value))

    def and_then(self, fn: Callable[[T], Outcome[U]]) -> Outcome[U]:
        """Chain another ``Outcome``-returning step onto the produced value."""
        return fn(self.value)

    def unwrap_or(self, default: T) -> T:
        return self.value

    def unwrap_or_else(self, fn: Callable[[str], T]) -> T:
        return self.value

    def is_produced(self) -> bool:
        return True

    def is_skipped(self) -> bool:
        return False

    def is_failed(self) -> bool:
        return False

    @property
    def reason(self) -> str | None:
        """The skip/fail message, or ``None`` for a produced value."""
        return None


@dataclass(frozen=True, slots=True)
class Skipped:
    """A precondition was not met — nothing to do, and that is fine."""

    reason: str

    def map(self, fn: Callable[[T], U]) -> Outcome[U]:
        return self

    def and_then(self, fn: Callable[[T], Outcome[U]]) -> Outcome[U]:
        return self

    def unwrap_or(self, default: T) -> T:
        return default

    def unwrap_or_else(self, fn: Callable[[str], T]) -> T:
        return fn(self.reason)

    def is_produced(self) -> bool:
        return False

    def is_skipped(self) -> bool:
        return True

    def is_failed(self) -> bool:
        return False


@dataclass(frozen=True, slots=True)
class Failed:
    """The tool ran but errored."""

    error: str

    def map(self, fn: Callable[[T], U]) -> Outcome[U]:
        return self

    def and_then(self, fn: Callable[[T], Outcome[U]]) -> Outcome[U]:
        return self

    def unwrap_or(self, default: T) -> T:
        return default

    def unwrap_or_else(self, fn: Callable[[str], T]) -> T:
        return fn(self.error)

    def is_produced(self) -> bool:
        return False

    def is_skipped(self) -> bool:
        return False

    def is_failed(self) -> bool:
        return True

    @property
    def reason(self) -> str | None:
        return self.error


#: A produced value, a skipped precondition, or a failure — the three states
#: every graceful-degradation wrapper actually has.
Outcome = Produced[T] | Skipped | Failed


def as_artifact(outcome: Outcome[dict], base: dict | None = None) -> dict:
    """Serialise *outcome* to the framework's existing on-disk dict shape.

    ``base`` is an optional dict of already-known fields (e.g. ``tool`` / ``ran``
    / ``ok`` a wrapper filled in before it knew the result). It is copied, never
    mutated. A :class:`Skipped` writes ``base[SKIP_KEY] = reason``; a
    :class:`Failed` writes ``base[FAIL_KEY] = error``; a :class:`Produced` merges
    its dict payload over ``base`` (so a produced ``{"ran": True}`` overwrites a
    base ``{"ran": False}``). The result is byte-identical to the hand-rolled
    dicts this type replaces.
    """
    data = dict(base) if base else {}
    match outcome:
        case Produced(value=value):
            data.update(value)
            return data
        case Skipped(reason=reason):
            data[SKIP_KEY] = reason
            return data
        case Failed(error=error):
            data[FAIL_KEY] = error
            return data
        case _:  # pragma: no cover - exhaustive over the union
            assert_never(outcome)


def from_dict(data: dict) -> Outcome[dict]:
    """Inverse of :func:`as_artifact` for a dict artifact.

    A non-empty ``skippedReason`` maps to :class:`Skipped`; an ``error`` key maps
    to :class:`Failed`; anything else is :class:`Produced` carrying the dict. An
    empty ``skippedReason`` (the "produced, with the key present but blank"
    convention) is treated as produced.
    """
    reason = data.get(SKIP_KEY)
    if isinstance(reason, str) and reason:
        return Skipped(reason)
    error = data.get(FAIL_KEY)
    if isinstance(error, str) and error:
        return Failed(error)
    return Produced(data)


def skipped(reason: str) -> Skipped:
    """Convenience constructor mirroring the read at the call site."""
    return Skipped(reason)


def produced(value: T) -> Produced[T]:
    """Convenience constructor mirroring the read at the call site."""
    return Produced(value)


def failed(error: str) -> Failed:
    """Convenience constructor mirroring the read at the call site."""
    return Failed(error)
