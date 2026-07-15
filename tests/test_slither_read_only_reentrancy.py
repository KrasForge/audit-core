"""Structural-validity tests for the read-only-reentrancy Slither detector.

Slither is an external binary that is absent in this environment and in CI, so
these tests assert the detector module's *structure* (parsed statically with
``ast`` — no import of the live ``slither`` package required) rather than its
runtime behaviour.  A single ``importorskip``-guarded test additionally imports
the module where ``slither`` happens to be installed.

The module under test is the additive read-only reentrancy complement; the
offline ``reentrancy_pass.py`` Python floor is untouched.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

_DETECTOR_PATH = (
    Path(__file__).resolve().parents[1]
    / "slither-plugin"
    / "slither_audit_core"
    / "detectors"
    / "read_only_reentrancy.py"
)

_SOURCE = _DETECTOR_PATH.read_text(encoding="utf-8")

_CLASS_NAME = "ReadOnlyReentrancy"


def _class_node() -> ast.ClassDef:
    tree = ast.parse(_SOURCE)
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == _CLASS_NAME:
            return node
    raise AssertionError(f"class {_CLASS_NAME} not found in {_DETECTOR_PATH}")


def _class_assignments(cls: ast.ClassDef) -> dict[str, ast.expr]:
    out: dict[str, ast.expr] = {}
    for stmt in cls.body:
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    out[target.id] = stmt.value
    return out


def _class_methods(cls: ast.ClassDef) -> set[str]:
    return {
        stmt.name
        for stmt in cls.body
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def _base_names(cls: ast.ClassDef) -> set[str]:
    names: set[str] = set()
    for base in cls.bases:
        if isinstance(base, ast.Name):
            names.add(base.id)
        elif isinstance(base, ast.Attribute):
            names.add(base.attr)
    return names


def test_detector_file_exists() -> None:
    assert _DETECTOR_PATH.is_file()


def test_source_is_valid_python() -> None:
    # ast.parse + compile both exercise syntactic validity without importing
    # (so no live slither needed).
    ast.parse(_SOURCE)
    compile(_SOURCE, str(_DETECTOR_PATH), "exec")


def test_class_subclasses_abstract_detector() -> None:
    assert "AbstractDetector" in _base_names(_class_node())


def test_required_classification_attributes_set() -> None:
    assigns = _class_assignments(_class_node())
    for attr in ("ARGUMENT", "HELP", "IMPACT", "CONFIDENCE"):
        assert attr in assigns, f"missing {attr}"


def test_wiki_attributes_set() -> None:
    assigns = _class_assignments(_class_node())
    for attr in (
        "WIKI",
        "WIKI_TITLE",
        "WIKI_DESCRIPTION",
        "WIKI_EXPLOIT_SCENARIO",
        "WIKI_RECOMMENDATION",
    ):
        assert attr in assigns, f"missing {attr}"


def test_argument_is_namespaced() -> None:
    value = _class_assignments(_class_node())["ARGUMENT"]
    assert isinstance(value, ast.Constant)
    assert value.value == "audit-core-read-only-reentrancy"


def test_impact_high_confidence_medium() -> None:
    # H shape → IMPACT HIGH / CONFIDENCE MEDIUM (matches the Python detector's
    # severity=high, confidence=medium).
    assigns = _class_assignments(_class_node())
    impact, confidence = assigns["IMPACT"], assigns["CONFIDENCE"]
    assert isinstance(impact, ast.Attribute) and impact.attr == "HIGH"
    assert isinstance(confidence, ast.Attribute) and confidence.attr == "MEDIUM"


def test_detect_method_defined() -> None:
    assert "_detect" in _class_methods(_class_node())


def test_write_after_call_ordering_helpers_present() -> None:
    # The genuinely additive mechanism vs the offline regex pass: real CFG-order
    # write-after-call detection plus an external-call classifier.
    methods = _class_methods(_class_node())
    assert "_writes_after_external_call" in methods
    assert "_node_makes_external_call" in methods


def test_getter_gate_is_view_and_reachable() -> None:
    # The read-only surface is an externally-reachable view/pure getter; guard
    # that both gates stay in the source so a future edit can't silently widen it.
    assert "fn.view or fn.pure" in _SOURCE
    assert '("public", "external")' in _SOURCE


def test_library_calls_excluded_guard() -> None:
    # Library calls run in the caller's context and cannot reenter — the guard
    # that excludes them must not be dropped.
    assert "not isinstance(ir, LibraryCall)" in _SOURCE


def test_does_not_reimplement_stock_cross_function_reentrancy() -> None:
    # Cross-function / reentrancy-eth is STOCK slither; this additive plugin must
    # implement only the read-only variant and define exactly one detector class.
    tree = ast.parse(_SOURCE)
    detector_classes = [
        node.name
        for node in tree.body
        if isinstance(node, ast.ClassDef) and "AbstractDetector" in _base_names(node)
    ]
    assert detector_classes == [_CLASS_NAME]


@pytest.mark.parametrize("attr", ["ARGUMENT", "HELP", "IMPACT", "CONFIDENCE"])
def test_runtime_attributes_when_slither_installed(attr: str) -> None:
    # Only runs where the live slither package is importable; skips otherwise.
    pytest.importorskip("slither")
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "slither_audit_core_read_only_reentrancy", _DETECTOR_PATH
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    from slither.detectors.abstract_detector import AbstractDetector

    cls = module.ReadOnlyReentrancy
    assert issubclass(cls, AbstractDetector)
    assert getattr(cls, attr) is not None
    assert callable(cls._detect)
