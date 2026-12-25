"""Typed, schema-validated artefact I/O.

Every audit-output artefact has (a) a dataclass in :mod:`audit_core.models` and
(b) a golden instance under ``audit_core/json/``.  The type information already
exists; historically nothing *enforced* it at read time, so consumers reached
for ``dict.get("plausibleButWrongKey")`` and degraded silently to the default
instead of raising when a producer never wrote the key.

This module closes that gap.  Instead of raw ``.get()`` on a plain dict, a
consumer does::

    from audit_core.artifact_io import load_artifact
    from audit_core.models import ScopeArtefact

    scope = load_artifact(path, ScopeArtefact)          # lenient
    scope = load_artifact(path, ScopeArtefact, strict=True)  # raise on drift

``load_artifact`` deserialises the JSON *through the dataclass*, so field access
is attribute access checked against the model.  In strict mode an unknown key
(present in the artefact but absent from the model — a producer typo or shape
drift) raises :class:`ArtifactSchemaError`.  :func:`schema_report` returns the
same information as structured data (unknown *and* missing keys) so callers can
log a warning instead of raising.
"""

from __future__ import annotations

import dataclasses
import json
import os
import threading
import types
import typing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

from audit_core.artifact_redaction import scrub_artifact

T = TypeVar("T")


class ArtifactSchemaError(ValueError):
    """Raised when an artefact's shape drifts from its dataclass model."""


@dataclass
class SchemaReport:
    """Structured diff between a JSON artefact and its dataclass model.

    ``unknown_keys`` are dotted paths present in the artefact but not on the
    model (drift / typos on the *producer* side).  ``missing_keys`` are model
    fields absent from the artefact (a key the producer never wrote — the exact
    shape that makes a consumer's ``.get(key, default)`` degrade silently).
    """

    model: str
    unknown_keys: list[str] = field(default_factory=list)
    missing_keys: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """True when the artefact matches the model with no drift."""
        return not self.unknown_keys and not self.missing_keys

    def summary(self) -> str:
        parts = []
        if self.unknown_keys:
            parts.append(f"unknown keys {sorted(self.unknown_keys)}")
        if self.missing_keys:
            parts.append(f"missing keys {sorted(self.missing_keys)}")
        detail = "; ".join(parts) if parts else "no drift"
        return f"{self.model}: {detail}"


# ── type introspection ──────────────────────────────────────────────────────


def _dataclass_arg(tp: Any) -> type | None:
    """Return the dataclass element type of ``tp`` (``X`` or ``list[X]``).

    Handles bare dataclasses, ``list[Dataclass]`` and ``Optional[Dataclass]``;
    returns ``None`` for scalars, ``dict``, ``list[str]`` and the like.
    """
    if isinstance(tp, type) and dataclasses.is_dataclass(tp):
        return tp
    origin = typing.get_origin(tp)
    args = typing.get_args(tp)
    if origin is list:
        if args and isinstance(args[0], type) and dataclasses.is_dataclass(args[0]):
            return args[0]
        return None
    if origin in (typing.Union, types.UnionType):  # Optional[Dataclass] / X | None
        for a in args:
            if isinstance(a, type) and dataclasses.is_dataclass(a):
                return a
    return None


def _is_list_of_dataclass(tp: Any) -> bool:
    return typing.get_origin(tp) is list and _dataclass_arg(tp) is not None


def _hints(cls: type) -> dict[str, Any]:
    """Resolved type hints for a dataclass (tolerant of forward refs)."""
    try:
        return typing.get_type_hints(cls)
    except Exception:  # pragma: no cover - defensive, unresolved forward ref
        return {f.name: f.type for f in dataclasses.fields(cls)}


# ── deserialisation ─────────────────────────────────────────────────────────


def from_dict(model: type[T], data: dict[str, Any]) -> T:
    """Build a dataclass instance of ``model`` from ``data`` (lenient).

    Nested dataclasses and ``list[Dataclass]`` fields are recursively
    constructed.  Unknown keys are ignored (use :func:`schema_report` or
    ``strict=True`` on :func:`load_artifact` to surface them).  Missing keys
    fall back to the field's default.
    """
    if not dataclasses.is_dataclass(model):
        raise TypeError(f"{model!r} is not a dataclass")
    if not isinstance(data, dict):
        raise ArtifactSchemaError(
            f"expected a JSON object for {model.__name__}, got {type(data).__name__}"
        )

    hints = _hints(model)
    field_names = {f.name for f in dataclasses.fields(model)}
    kwargs: dict[str, Any] = {}
    for name in field_names:
        if name not in data:
            continue
        value = data[name]
        tp = hints.get(name)
        inner = _dataclass_arg(tp) if tp is not None else None
        if inner is None:
            kwargs[name] = value
        elif _is_list_of_dataclass(tp):
            kwargs[name] = [
                from_dict(inner, v) if isinstance(v, dict) else v
                for v in (value or [])
            ]
        elif isinstance(value, dict):
            kwargs[name] = from_dict(inner, value)
        else:
            kwargs[name] = value
    return model(**kwargs)  # type: ignore[return-value]


# ── schema diffing ──────────────────────────────────────────────────────────


def _model_key_paths(cls: type, prefix: str = "", _seen: frozenset = frozenset()) -> set[str]:
    """Dotted key paths reachable on a dataclass model."""
    if not dataclasses.is_dataclass(cls) or cls in _seen:
        return set()
    seen = _seen | {cls}
    hints = _hints(cls)
    keys: set[str] = set()
    for f in dataclasses.fields(cls):
        full = f"{prefix}.{f.name}" if prefix else f.name
        keys.add(full)
        inner = _dataclass_arg(hints.get(f.name, f.type))
        if inner is not None:
            keys |= _model_key_paths(inner, full, seen)
    return keys


def _data_key_paths(data: Any, prefix: str = "") -> set[str]:
    """Dotted key paths present in a decoded JSON value."""
    keys: set[str] = set()
    if isinstance(data, dict):
        for k, v in data.items():
            full = f"{prefix}.{k}" if prefix else k
            keys.add(full)
            keys |= _data_key_paths(v, full)
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                keys |= _data_key_paths(item, prefix)
    return keys


def _unknown_paths(data: Any, model: type, prefix: str = "") -> set[str]:
    """Object keys in ``data`` that the ``model`` dataclass does not declare.

    Descends only into fields the model types as a dataclass (or
    ``list[Dataclass]``); the interior of a scalar or opaque ``dict`` field is
    treated as free-form and never flagged as drift.
    """
    if not isinstance(data, dict):
        return set()
    hints = _hints(model)
    field_types = {f.name: hints.get(f.name, f.type) for f in dataclasses.fields(model)}
    unknown: set[str] = set()
    for k, v in data.items():
        full = f"{prefix}.{k}" if prefix else k
        if k not in field_types:
            unknown.add(full)
            continue
        tp = field_types[k]
        inner = _dataclass_arg(tp)
        if inner is None:
            continue
        if _is_list_of_dataclass(tp) and isinstance(v, list):
            for item in v:
                unknown |= _unknown_paths(item, inner, full)
        elif isinstance(v, dict):
            unknown |= _unknown_paths(v, inner, full)
    return unknown


def schema_report(data: dict[str, Any], model: type) -> SchemaReport:
    """Diff a decoded JSON artefact against its dataclass ``model``.

    ``unknown_keys`` are object keys the model does not declare (drift / typos);
    the interiors of opaque ``dict`` fields (e.g. ``chains[].addresses``) are
    free-form and never flagged.  ``missing_keys`` are model field paths absent
    from the artefact — the "producer never wrote it" shape.
    """
    if not dataclasses.is_dataclass(model):
        raise TypeError(f"{model!r} is not a dataclass")
    unknown = sorted(_unknown_paths(data, model))
    # A ``jev`` field is written only beside a typed-model answer and dropped
    # when empty (models._Artefact.to_dict), so its absence is the normal
    # keyless shape, not a producer that forgot a key. (#3711)
    missing = sorted(
        k for k in _model_key_paths(model) - _data_key_paths(data)
        if k.rsplit(".", 1)[-1] != "jev"
    )
    return SchemaReport(model=model.__name__, unknown_keys=unknown, missing_keys=missing)


# ── public I/O ──────────────────────────────────────────────────────────────


def write_text(
    path: str | Path, text: str, encoding: str = "utf-8", errors: str | None = None,
) -> int:
    """The one way audit-core writes a text file. Secrets are masked here.

    A drop-in for ``Path.write_text``. Redaction used to be a p8 concern, so a
    key read out of the target's ``.env`` was already on disk in every earlier
    artefact. ``tests/test_artifact_redaction.py`` fails on a raw
    ``.write_text`` anywhere else in the package, which is what keeps a new
    producer from reopening that. (AUDIT-202)
    """
    p = Path(path)
    return p.write_text(
        scrub_artifact(text, p.suffix), encoding=encoding, errors=errors)


def atomic_write_text(path: str | Path, text: str) -> None:
    """Write ``text`` to ``path`` atomically: temp sibling, fsync, ``os.replace``.

    ``Path.write_text`` opens the target with ``"w"``, so the file is truncated
    to zero *before* the first byte of the new content lands.  An interruption
    in that window — OOM kill on a multi-MB ``static-analysis.json`` fold,
    ``Ctrl-C``, the container being reclaimed, ``ENOSPC`` — left the artefact
    torn: the previous, valid version destroyed and the next phase loading
    truncated JSON.  "All state is on disk" only makes the pipeline resumable if
    a reader sees either the old artefact or the new one, never half of either.

    The temp file is a *sibling* (same directory ⇒ same filesystem), so
    ``os.replace`` is a real atomic rename on POSIX and on Windows rather than a
    cross-device copy; the flush+fsync before it makes the new content durable,
    not merely atomic across a process crash. (#2890)
    """
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    text = scrub_artifact(text, p.suffix)
    # pid *and* thread: two threads of one process are two writers.
    tmp = p.with_name(f".{p.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, p)
    finally:
        # os.replace consumes tmp on success; on a failed write drop the
        # leftover sibling so a crash never strands a partial file next to the
        # artefact it was meant to become.
        try:
            tmp.unlink()
        except OSError:
            pass


def _type_errors_for_value(value: Any, tp: Any, path: str) -> list[str]:
    """Return schema type-mismatch descriptions for *value* against *tp*."""
    if tp is typing.Any or tp is object:
        return []
    origin = typing.get_origin(tp)
    args = typing.get_args(tp)
    if origin in (typing.Union, types.UnionType):
        if value is None and type(None) in args:
            return []
        for member in args:
            if member is not type(None) and not _type_errors_for_value(value, member, path):
                return []
        return [f"{path}: got {type(value).__name__}, expected {tp}"]
    if value is None:
        return [f"{path}: got NoneType, expected {tp}"]
    if isinstance(tp, type) and dataclasses.is_dataclass(tp):
        if not isinstance(value, dict):
            return [f"{path}: expected object for {tp.__name__}, got {type(value).__name__}"]
        return _type_errors(value, tp, path)
    if origin is list or tp is list:
        if not isinstance(value, list):
            return [f"{path}: expected array, got {type(value).__name__}"]
        if args:
            errs: list[str] = []
            for idx, item in enumerate(value):
                errs.extend(_type_errors_for_value(item, args[0], f"{path}[{idx}]"))
            return errs
        return []
    if origin is dict or tp is dict:
        if not isinstance(value, dict):
            return [f"{path}: expected object, got {type(value).__name__}"]
        return []
    if tp is bool:
        if not isinstance(value, bool):
            return [f"{path}: expected bool, got {type(value).__name__}"]
        return []
    if tp is int:
        if isinstance(value, bool) or not isinstance(value, int):
            return [f"{path}: expected int, got {type(value).__name__}"]
        return []
    if tp is float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return [f"{path}: expected number, got {type(value).__name__}"]
        return []
    if tp is str:
        if not isinstance(value, str):
            return [f"{path}: expected str, got {type(value).__name__}"]
        return []
    return []


def _type_errors(data: Any, model: type, prefix: str = "") -> list[str]:
    """Validate present field values in *data* against *model*'s declared types."""
    if not isinstance(data, dict):
        return [f"{prefix or model.__name__}: expected object, got {type(data).__name__}"]
    hints = _hints(model)
    errs: list[str] = []
    for f in dataclasses.fields(model):
        if f.name not in data:
            continue
        full = f"{prefix}.{f.name}" if prefix else f.name
        errs.extend(_type_errors_for_value(data[f.name], hints.get(f.name, f.type), full))
    return errs


def loads_artifact(text: str, model: type[T], *, strict: bool = False) -> T:
    """Deserialise a JSON *string* into ``model`` (see :func:`load_artifact`)."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise ArtifactSchemaError(f"invalid JSON for {model.__name__}: {e}") from e
    if not isinstance(data, dict):
        raise ArtifactSchemaError(
            f"expected a JSON object for {model.__name__}, got {type(data).__name__}"
        )
    if strict:
        report = schema_report(data, model)
        if report.unknown_keys:
            raise ArtifactSchemaError(
                f"{model.__name__} artefact has unknown keys: {report.unknown_keys}"
            )
        type_errs = _type_errors(data, model)
        if type_errs:
            raise ArtifactSchemaError(
                f"{model.__name__} artefact has schema type errors: {type_errs}"
            )
    return from_dict(model, data)


def load_artifact(path: str | Path, model: type[T], *, strict: bool = False) -> T:
    """Load ``path`` as a JSON artefact and deserialise it into ``model``.

    In ``strict`` mode an unknown key (drift from the model) raises
    :class:`ArtifactSchemaError` instead of being silently dropped.  Callers
    that prefer a warning over a hard failure should use :func:`schema_report`.
    """
    p = Path(path)
    try:
        text = p.read_text()
    except FileNotFoundError as e:
        raise ArtifactSchemaError(f"artefact not found: {p}") from e
    return loads_artifact(text, model, strict=strict)


def dump_artifact(obj: Any, path: str | Path | None = None) -> dict[str, Any]:
    """Serialise a dataclass artefact ``obj`` to a JSON-ready dict.

    When ``path`` is given the dict is also written there as pretty JSON.
    Returns the dict either way so callers can serialise it themselves.
    """
    if not dataclasses.is_dataclass(obj) or isinstance(obj, type):
        raise TypeError(f"dump_artifact expects a dataclass instance, got {obj!r}")
    data = dataclasses.asdict(obj)
    if path is not None:
        # Atomic replace rather than truncate-in-place: every typed artefact
        # flows through here, so a crash mid-write must leave the previous
        # version whole instead of a half-written file. (#2890)
        atomic_write_text(path, json.dumps(data, indent=2) + "\n")
    return data


def blank_exemplar(model: type, _seen: frozenset = frozenset()) -> dict[str, Any]:
    """The canonical *documented* shape of ``model``: defaults, one element deep.

    ``dataclasses.asdict(Model())`` leaves every list empty, and an empty list
    declares no element shape — so a golden template built that way documents
    none of the fields the elements actually carry, and a consumer written
    against the template does not learn that ``lifecycle[].files`` or
    ``tokenSurface.hasReceive`` exist. This fills each ``list[Dataclass]`` field
    with exactly one blank element (recursively), which is the shape the p4
    recorder goldens already ship by hand.

    Recursion stops at a model already on the path, so a self-referential
    element (an attack-tree node holding children of its own type) documents one
    level rather than looping. (#2478, #3214, #3216)
    """
    if not dataclasses.is_dataclass(model) or isinstance(model, type) is False:
        raise TypeError(f"blank_exemplar expects a dataclass type, got {model!r}")
    seen = _seen | {model}
    hints = _hints(model)
    out: dict[str, Any] = {}
    for f in dataclasses.fields(model):
        tp = hints.get(f.name, f.type)
        inner = _dataclass_arg(tp)
        if inner is not None and inner not in seen:
            exemplar = blank_exemplar(inner, seen)
            out[f.name] = [exemplar] if _is_list_of_dataclass(tp) else exemplar
            continue
        if inner is not None:  # self-referential — stop, keep the shape empty
            out[f.name] = [] if _is_list_of_dataclass(tp) else {}
            continue
        default = _field_default(f)
        out[f.name] = default
    return out


def _field_default(f: dataclasses.Field) -> Any:
    """A JSON-ready default for a non-dataclass field."""
    if f.default is not dataclasses.MISSING:
        return f.default
    if f.default_factory is not dataclasses.MISSING:  # type: ignore[misc]
        return f.default_factory()  # type: ignore[misc]
    return ""
