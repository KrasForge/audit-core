"""Golden-template ↔ model agreement for the p3 triage artefacts.

`tests/test_init.py` guards *which keys* a template declares. These tests guard
the other half of the contract for the two Phase-3 templates: that each
placeholder's JSON *type* is the type the model actually emits. A golden
template is the shape a reader (and `validate`/`doctor`) infers the artefact
from, so a placeholder of the wrong type mis-declares the field just as surely
as omitting it. (#2817)
"""

from __future__ import annotations

import dataclasses
import json
import types
import typing
from pathlib import Path

import pytest

from audit_core.init import _templates_root
from audit_core.models import StaticAnalysis, Triage

_P3 = "p3_automated_triage"

# The p3 templates this module owns, with the model each one documents.
_P3_TEMPLATES: list[tuple[str, type]] = [
    ("static-analysis.json", StaticAnalysis),
    ("triage.json", Triage),
]


def _type_compatible(value: object, tp: object) -> bool:
    """True when a template placeholder is a legal instance of the model type.

    Deliberately permissive where JSON cannot distinguish: an int literal is
    accepted for a `float` field (JSON has one number type), and an untyped
    container is accepted as-is. `bool` is checked before `int` because
    `bool` is an `int` subclass and `True` is not a legal `int` placeholder.
    """
    origin = typing.get_origin(tp)
    args = typing.get_args(tp)
    if origin in (types.UnionType, typing.Union):
        return any(_type_compatible(value, a) for a in args)
    if tp is type(None):
        return value is None
    if origin is list:
        if not isinstance(value, list):
            return False
        return not args or all(_type_compatible(v, args[0]) for v in value)
    if origin is dict:
        return isinstance(value, dict)
    if dataclasses.is_dataclass(tp):
        return isinstance(value, dict)
    if tp is bool:
        return isinstance(value, bool)
    if tp is int:
        return isinstance(value, int) and not isinstance(value, bool)
    if tp is float:
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if tp is str:
        return isinstance(value, str)
    return True


def _type_mismatches(data: dict, cls: type, prefix: str = "") -> list[str]:
    """Dotted paths where the template's placeholder type contradicts ``cls``."""
    bad: list[str] = []
    hints = typing.get_type_hints(cls)
    for f in dataclasses.fields(cls):
        if f.name not in data:
            continue  # key omissions are test_init.py's contract, not this one
        full = f"{prefix}.{f.name}" if prefix else f.name
        tp = hints[f.name]
        value = data[f.name]
        if not _type_compatible(value, tp):
            bad.append(f"{full}: template has {value!r}, model declares {tp}")
            continue
        args = typing.get_args(tp)
        if typing.get_origin(tp) is list and args and dataclasses.is_dataclass(args[0]):
            for item in value:
                bad += _type_mismatches(item, args[0], full)
        elif dataclasses.is_dataclass(tp) and isinstance(value, dict):
            bad += _type_mismatches(value, tp, full)
    return bad


def _load(name: str) -> dict:
    return json.loads((Path(_templates_root()) / _P3 / name).read_text())


@pytest.mark.parametrize(
    "name,model_cls",
    [pytest.param(n, c, id=n) for n, c in _P3_TEMPLATES],
)
def test_p3_template_placeholders_are_type_correct(name: str, model_cls: type) -> None:
    # static-analysis.json declared `runs[].returnCode` as `""` while the model
    # types it `int | None` — the field whose whole point is that `null` means
    # "exit code not recorded" and `0` means "the tool ran clean". A string
    # placeholder erases that distinction for anyone reading the golden template
    # as the shape contract, and reads as if a blank were the not-recorded
    # sentinel. (#2817)
    mismatches = _type_mismatches(_load(name), model_cls)
    assert not mismatches, (
        f"{_P3}/{name} placeholder types contradict the model: {mismatches}"
    )


def test_static_analysis_run_records_its_exit_status() -> None:
    # #2817 also claimed `runs[]` omits `status`/`returnCode`/`error`. It does
    # not — they were added with the run-status model — but "empty ≠ clean"
    # depends on them being *documented*: without them a reader cannot tell a
    # scanner that crashed from one that found nothing. Lock all three in. (#2817)
    run = _load("static-analysis.json")["runs"][0]
    assert "returnCode" in run
    assert run["returnCode"] is None
    assert run["status"] == ""
    assert run["error"] == ""


def test_triage_items_document_tool_and_llm_reasoning() -> None:
    # #2817 also claimed triage.json omits `tool`/`llmReasoning` on
    # confirmedLeads[]/suspicious[] and `llmReasoning` on dismissed[]. It does
    # not, but `tool` is what the independent-corroboration check keys off and
    # `llmReasoning` is why a lead was kept or dropped — an undocumented
    # provenance field is one a producer quietly stops writing. (#2817)
    tmpl = _load("triage.json")
    for key in ("confirmedLeads", "suspicious"):
        item = tmpl[key][0]
        assert item["tool"] == "", key
        assert item["llmReasoning"] == "", key
    assert tmpl["dismissed"][0]["llmReasoning"] == ""
