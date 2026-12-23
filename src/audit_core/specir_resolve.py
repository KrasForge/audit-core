"""Type-checked SpecIR emit — resolve accessors against real getters (#2065).

``invariant_library._has_getter`` is a regex trying to decide, textually, whether
``target.foo()`` is a callable public/external getter — precisely because emitting
a call to a non-getter breaks the whole suite build (#1803, #1819). A term IR
turns that guess into a *resolution* pass: walk a :mod:`SpecIR` term and check
every ``get(target, name)`` against the target's **actual** public/external
getter set (from the frontend AST, #2054), including the implicit getters public
state variables generate. An invariant with an unresolvable accessor is flagged
*before* lowering, with a recorded reason — never emitted as broken Solidity.

This retires the "member not found" build-failure class by construction.
"""

# Not connected yet: no command or tool reaches this module.

from __future__ import annotations

from dataclasses import dataclass

from audit_core.frontend import SourceUnit, parse_sources
from audit_core.specir import Term, accessors, pretty


def getter_set(unit: SourceUnit) -> dict[str, set[str]]:
    """``{contract: {callable getter names}}`` for a parsed source unit.

    A getter is a public/external function, or a public state variable (which
    Solidity gives an implicit getter of the same name).
    """
    out: dict[str, set[str]] = {}
    for c in unit.contracts:
        names: set[str] = set()
        for fn in c.functions:
            if fn.visibility in ("public", "external") and fn.name:
                names.add(fn.name)
        for v in c.state_vars:
            if v.visibility == "public":
                names.add(v.name)
        out[c.name] = names
    return out


def getters_from_sources(sources: list[tuple[str, str]]) -> dict[str, set[str]]:
    """Union the getter sets across every parsed source file."""
    merged: dict[str, set[str]] = {}
    for unit in parse_sources(sources):
        for contract, names in getter_set(unit).items():
            merged.setdefault(contract, set()).update(names)
    return merged


@dataclass(frozen=True, slots=True)
class ResolveResult:
    """Which accessors in a term resolve to real getters, and which do not."""

    resolved: tuple[tuple[str, str], ...]
    unresolved: tuple[tuple[str, str], ...]

    @property
    def ok(self) -> bool:
        return not self.unresolved

    def reason(self) -> str:
        if self.ok:
            return ""
        missing = ", ".join(f"{t}.{a}()" for t, a in self.unresolved)
        return f"accessor(s) not a public/external getter of the target: {missing}"

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "resolved": [f"{t}.{a}" for t, a in self.resolved],
            "unresolved": [f"{t}.{a}" for t, a in self.unresolved],
        }


def resolve(term: Term, getters: dict[str, set[str]]) -> ResolveResult:
    """Check every ``get(target, name)`` in *term* against *getters*.

    A target absent from *getters* (e.g. the abstract deploy-target alias the
    library uses) resolves permissively — only a target present with the name
    *missing* is a hard unresolved accessor, mirroring how ``_has_getter`` scopes
    to the target's own body.
    """
    resolved: list[tuple[str, str]] = []
    unresolved: list[tuple[str, str]] = []
    for target, name in sorted(accessors(term)):
        known = getters.get(target)
        if known is None or name in known:
            resolved.append((target, name))
        else:
            unresolved.append((target, name))
    return ResolveResult(tuple(resolved), tuple(unresolved))


def resolve_against_sources(term: Term, sources: list[tuple[str, str]]) -> ResolveResult:
    """Resolve *term*'s accessors against the getters parsed from *sources*."""
    return resolve(term, getters_from_sources(sources))


def check_emittable(term: Term, sources: list[tuple[str, str]]) -> tuple[bool, str]:
    """``(ok, reason)`` — is this term safe to lower against *sources*?

    The gate the lowerings (#2063/#2064) consult before emitting: ``ok`` false
    means at least one accessor is not a real getter, so the invariant is skipped
    with ``reason`` rather than emitted as code that will not build.
    """
    result = resolve_against_sources(term, sources)
    if result.ok:
        return True, ""
    return False, f"{pretty(term)}: {result.reason()}"
