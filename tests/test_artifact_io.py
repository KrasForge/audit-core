"""Tests for typed, schema-validated artefact I/O.

Two layers:

* unit tests over synthetic dataclasses, locking in the strict/lenient
  deserialisation and the structured :class:`SchemaReport` contract;
* a golden-corpus contract test that feeds every shipped golden artefact
  through :func:`load_artifact` into its real dataclass model and asserts zero
  field-misses — the cross-phase "wrong-field read" defect class, encoded as a
  regression guard.
"""

from __future__ import annotations

import builtins
import dataclasses
import errno
import io
import json
import os
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from audit_core.artifact_io import (
    ArtifactSchemaError,
    SchemaReport,
    atomic_write_text,
    dump_artifact,
    from_dict,
    load_artifact,
    loads_artifact,
    schema_report,
)
from audit_core.init import _templates_root

# Reuse the canonical template→model map so this stays in lock-step with init.
from tests.test_init import _TEMPLATE_MODEL_MAP


def _model_top_keys(cls: type) -> set[str]:
    return {f.name for f in dataclasses.fields(cls)}


# ── synthetic models ────────────────────────────────────────────────────────


@dataclass
class Inner:
    a: str = ""
    b: int = 0


@dataclass
class Outer:
    name: str = ""
    tags: list[str] = field(default_factory=list)
    child: Inner = field(default_factory=Inner)
    children: list[Inner] = field(default_factory=list)
    blob: dict = field(default_factory=dict)


# ── from_dict / deserialisation ─────────────────────────────────────────────


def test_from_dict_builds_nested_and_lists() -> None:
    obj = from_dict(
        Outer,
        {
            "name": "x",
            "tags": ["t1", "t2"],
            "child": {"a": "hi", "b": 3},
            "children": [{"a": "c1"}, {"a": "c2", "b": 9}],
            "blob": {"free": {"form": 1}},
        },
    )
    assert isinstance(obj, Outer)
    assert isinstance(obj.child, Inner)
    assert obj.child.b == 3
    assert [c.a for c in obj.children] == ["c1", "c2"]
    assert obj.children[1].b == 9
    assert obj.blob == {"free": {"form": 1}}


def test_from_dict_missing_keys_use_defaults() -> None:
    obj = from_dict(Outer, {"name": "only"})
    assert obj.name == "only"
    assert obj.tags == []
    assert obj.child == Inner()


def test_from_dict_ignores_unknown_keys() -> None:
    obj = from_dict(Outer, {"name": "x", "bogus": 1})
    assert obj.name == "x"
    assert not hasattr(obj, "bogus")


def test_from_dict_rejects_non_dataclass() -> None:
    with pytest.raises(TypeError):
        from_dict(dict, {})  # type: ignore[arg-type]


def test_from_dict_rejects_non_object() -> None:
    with pytest.raises(ArtifactSchemaError):
        from_dict(Outer, [1, 2, 3])  # type: ignore[arg-type]


# ── schema_report ───────────────────────────────────────────────────────────


def test_schema_report_clean() -> None:
    rep = schema_report(
        {
            "name": "x",
            "tags": [],
            "child": {"a": "", "b": 0},
            "children": [{"a": "", "b": 0}],
            "blob": {},
        },
        Outer,
    )
    assert isinstance(rep, SchemaReport)
    assert rep.ok
    assert rep.unknown_keys == []


def test_schema_report_flags_unknown_top_and_nested() -> None:
    rep = schema_report(
        {"name": "x", "child": {"a": "", "typo": 1}, "extra": 2},
        Outer,
    )
    assert "extra" in rep.unknown_keys
    assert "child.typo" in rep.unknown_keys
    assert not rep.ok


def test_schema_report_flags_unknown_in_list_element() -> None:
    rep = schema_report({"children": [{"a": "ok"}, {"wrong": 1}]}, Outer)
    assert "children.wrong" in rep.unknown_keys


def test_schema_report_reports_missing_keys() -> None:
    rep = schema_report({"name": "x"}, Outer)
    assert "tags" in rep.missing_keys
    assert "child" in rep.missing_keys


def test_schema_report_ignores_opaque_dict_interior() -> None:
    # Free-form contents of a `dict` field must not read as unknown keys.
    rep = schema_report({"blob": {"anything": {"nested": True}}}, Outer)
    assert rep.unknown_keys == []


def test_schema_report_summary_mentions_drift() -> None:
    rep = schema_report({"name": "x", "extra": 1}, Outer)
    assert "extra" in rep.summary()
    assert Outer.__name__ in rep.summary()


# ── load / loads / dump ─────────────────────────────────────────────────────


def test_loads_lenient_drops_unknown() -> None:
    obj = loads_artifact(json.dumps({"name": "x", "nope": 1}), Outer)
    assert obj.name == "x"


def test_loads_strict_raises_on_unknown() -> None:
    with pytest.raises(ArtifactSchemaError, match="unknown keys"):
        loads_artifact(json.dumps({"name": "x", "nope": 1}), Outer, strict=True)


def test_loads_strict_allows_clean_artifact() -> None:
    obj = loads_artifact(json.dumps({"name": "x"}), Outer, strict=True)
    assert obj.name == "x"


def test_loads_invalid_json_raises_schema_error() -> None:
    with pytest.raises(ArtifactSchemaError, match="invalid JSON"):
        loads_artifact("{not json", Outer)


def test_load_artifact_roundtrip(tmp_path: Path) -> None:
    src = Outer(name="rt", tags=["a"], children=[Inner(a="c", b=1)])
    p = tmp_path / "sub" / "art.json"
    data = dump_artifact(src, p)
    assert p.exists()
    assert data["name"] == "rt"
    back = load_artifact(p, Outer)
    assert back == src


def test_load_artifact_missing_file() -> None:
    with pytest.raises(ArtifactSchemaError, match="not found"):
        load_artifact("/no/such/artifact.json", Outer)


def test_load_artifact_strict_on_disk(tmp_path: Path) -> None:
    p = tmp_path / "drift.json"
    p.write_text(json.dumps({"name": "x", "surprise": True}))
    with pytest.raises(ArtifactSchemaError):
        load_artifact(p, Outer, strict=True)
    # lenient still works
    assert load_artifact(p, Outer).name == "x"


def test_dump_artifact_rejects_non_dataclass() -> None:
    with pytest.raises(TypeError):
        dump_artifact({"not": "a dataclass"})
    with pytest.raises(TypeError):
        dump_artifact(Outer)  # a class, not an instance


# ── golden-corpus contract test ─────────────────────────────────────────────


@pytest.mark.parametrize(
    "phase,name,model_cls",
    [
        pytest.param(phase, name, cls, id=f"{phase}/{name}")
        for (phase, name), cls in sorted(_TEMPLATE_MODEL_MAP.items())
    ],
)
def test_golden_artifact_loads_with_zero_field_miss(
    phase: str, name: str, model_cls: type,
) -> None:
    """Every golden producer artefact must feed into its model with no drift.

    An unknown key here means the golden artefact carries a field the consuming
    model does not know about (or vice-versa via a typo) — precisely the
    wrong-field/wrong-shape read this contract guards against.
    """
    tmpl_path = _templates_root() / phase / name
    data = json.loads(tmpl_path.read_text())
    # `meta` is template-only scaffolding on some artefacts, not a model field.
    if "meta" not in _model_top_keys(model_cls):
        data.pop("meta", None)

    rep = schema_report(data, model_cls)
    assert rep.unknown_keys == [], (
        f"{phase}/{name} has keys unknown to {model_cls.__name__}: {rep.unknown_keys}"
    )
    # And it actually deserialises into the strongly-typed model.
    obj = from_dict(model_cls, data)
    assert type(obj).__name__ == model_cls.__name__


# ── atomic writes ───────────────────────────────────────────────────────────


def _enospc_open_under(root: Path):
    """A drop-in ``open`` that truncates as usual, then fails the write.

    Models the interruption window the in-place write exposed: the ``"w"``
    truncation has already hit the disk when the process dies (OOM kill,
    ``Ctrl-C``, ``ENOSPC``).
    """
    real_open = io.open

    def failing_open(file, mode="r", *args, **kwargs):
        fh = real_open(file, mode, *args, **kwargs)
        if "w" in mode and str(file).startswith(str(root)):
            fh.close()  # the truncation is already on disk at this point
            raise OSError(errno.ENOSPC, "No space left on device")
        return fh

    return failing_open


def test_dump_artifact_torn_write_keeps_previous_artefact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A write interrupted partway used to destroy the artefact: `Path.write_text`
    # truncates the target to zero before the first byte lands, so an OOM kill /
    # Ctrl-C / ENOSPC left the next phase loading a torn file instead of the
    # previous, valid version — the on-disk resumability guarantee. (#2890)
    p = tmp_path / "p0_scoping" / "scope.json"
    dump_artifact(Outer(name="before"), p)

    with monkeypatch.context() as mp:
        failing_open = _enospc_open_under(tmp_path)
        mp.setattr(io, "open", failing_open)  # pathlib routes through io.open
        mp.setattr(builtins, "open", failing_open)
        with pytest.raises(OSError):
            dump_artifact(Outer(name="after"), p)

    assert load_artifact(p, Outer).name == "before"


def test_dump_artifact_leaves_no_temp_sibling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The atomic write must clean up after itself on both paths: a stranded
    # `.scope.json.tmp.<pid>` sibling is a half-written artefact sitting in the
    # output directory, which artefact listings and later phases would pick
    # up. (#2890)
    p = tmp_path / "scope.json"
    dump_artifact(Outer(name="ok"), p)
    assert sorted(q.name for q in tmp_path.iterdir()) == ["scope.json"]

    with monkeypatch.context() as mp:
        failing_open = _enospc_open_under(tmp_path)
        mp.setattr(io, "open", failing_open)
        mp.setattr(builtins, "open", failing_open)
        with pytest.raises(OSError):
            dump_artifact(Outer(name="torn"), p)

    assert sorted(q.name for q in tmp_path.iterdir()) == ["scope.json"]


def test_dump_artifact_never_exposes_a_truncated_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A reader racing the write (a resuming phase, an auditor inspecting
    # audit-output) must observe the old artefact or the new one, never the
    # empty file the in-place truncation exposed for the whole write. (#2890)
    p = tmp_path / "scope.json"
    dump_artifact(Outer(name="before"), p)

    observed: list[str] = []
    real_fsync = os.fsync

    def probing_fsync(fd: int) -> None:
        observed.append(p.read_text())  # mid-write: content must still be old
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", probing_fsync)
    dump_artifact(Outer(name="after"), p)

    assert observed, "the new content was never staged out-of-place"
    assert all(json.loads(text)["name"] == "before" for text in observed)
    assert load_artifact(p, Outer).name == "after"


def test_atomic_write_text_creates_parents_and_replaces(tmp_path: Path) -> None:
    # The shared helper the other ~250 in-place `write_text` call sites migrate
    # to: same create-parents behaviour, whole-file replacement. (#2890)
    p = tmp_path / "nested" / "deeper" / "raw.txt"
    atomic_write_text(p, "first\n")
    assert p.read_text() == "first\n"
    atomic_write_text(p, "second\n")
    assert p.read_text() == "second\n"
    assert sorted(q.name for q in p.parent.iterdir()) == ["raw.txt"]
