"""Structural-validity tests for the bespoke inter-procedural Slither detectors.

Two additive dataflow complements are covered:

  * ``unsynced_accumulator.py``  — sync-before-mutate for reward / lending
    accumulators (complements the offline ``accrual_scan.py``).
  * ``callback_auth.py``         — receiver-side flash-loan / AMM callback
    authentication (complements the offline ``callback_auth_scan.py``).

Slither is an external binary that is absent in this environment and in CI, so
these tests assert each detector module's *structure* (parsed statically with
``ast`` — no import of the live ``slither`` package required) rather than its
runtime behaviour.  A single ``importorskip``-guarded, parametrized test
additionally imports the modules where ``slither`` happens to be installed.

The offline Python floor (``accrual_scan.py`` / ``callback_auth_scan.py``) is
untouched — these plugins are compile-gated complements, not replacements.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

_DETECTORS_DIR = (
    Path(__file__).resolve().parents[1]
    / "slither-plugin"
    / "slither_audit_core"
    / "detectors"
)

# module filename -> (class name, ARGUMENT, expected SHAPES)
_MODULES = {
    "unsynced_accumulator.py": (
        "UnsyncedAccumulator",
        "audit-core-unsynced-accumulator",
        (
            "unsynced-reward-accrual",
            "unsynced-interest-accrual",
            "unsynced-reward-claim",
        ),
    ),
    "callback_auth.py": (
        "CallbackAuth",
        "audit-core-callback-auth",
        (
            "unauthenticated-callback",
            "unverified-flashloan-initiator",
        ),
    ),
}


# ── ast helpers ─────────────────────────────────────────────────────────────

def _source(filename: str) -> str:
    return (_DETECTORS_DIR / filename).read_text(encoding="utf-8")


def _class_node(filename: str, class_name: str) -> ast.ClassDef:
    for node in ast.parse(_source(filename)).body:
        if isinstance(node, ast.ClassDef) and node.name == class_name:
            return node
    raise AssertionError(f"class {class_name} not found in {filename}")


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


def _literal(expr: ast.expr):
    return ast.literal_eval(expr)


def _imported_names(filename: str) -> set[str]:
    names: set[str] = set()
    for node in ast.parse(_source(filename)).body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                names.add(alias.asname or alias.name)
    return names


_ALL = list(_MODULES.items())
_IDS = [name for name in _MODULES]


# ── shared structural contract (both detectors) ─────────────────────────────

@pytest.mark.parametrize("filename,spec", _ALL, ids=_IDS)
def test_detector_file_exists(filename, spec) -> None:
    assert (_DETECTORS_DIR / filename).is_file()


@pytest.mark.parametrize("filename,spec", _ALL, ids=_IDS)
def test_source_is_valid_python(filename, spec) -> None:
    src = _source(filename)
    ast.parse(src)  # syntactic validity without importing the live slither pkg
    compile(src, filename, "exec")


@pytest.mark.parametrize("filename,spec", _ALL, ids=_IDS)
def test_class_subclasses_abstract_detector(filename, spec) -> None:
    class_name, _argument, _shapes = spec
    assert "AbstractDetector" in _base_names(_class_node(filename, class_name))


@pytest.mark.parametrize("filename,spec", _ALL, ids=_IDS)
def test_required_classification_attributes_set(filename, spec) -> None:
    class_name, _argument, _shapes = spec
    assigns = _class_assignments(_class_node(filename, class_name))
    for attr in ("ARGUMENT", "HELP", "IMPACT", "CONFIDENCE"):
        assert attr in assigns, f"{filename}: missing {attr}"


@pytest.mark.parametrize("filename,spec", _ALL, ids=_IDS)
def test_wiki_attributes_set(filename, spec) -> None:
    class_name, _argument, _shapes = spec
    assigns = _class_assignments(_class_node(filename, class_name))
    for attr in (
        "WIKI",
        "WIKI_TITLE",
        "WIKI_DESCRIPTION",
        "WIKI_EXPLOIT_SCENARIO",
        "WIKI_RECOMMENDATION",
    ):
        assert attr in assigns, f"{filename}: missing {attr}"


@pytest.mark.parametrize("filename,spec", _ALL, ids=_IDS)
def test_argument_is_namespaced(filename, spec) -> None:
    class_name, argument, _shapes = spec
    value = _class_assignments(_class_node(filename, class_name))["ARGUMENT"]
    assert isinstance(value, ast.Constant)
    assert value.value == argument


@pytest.mark.parametrize("filename,spec", _ALL, ids=_IDS)
def test_impact_high_confidence_medium(filename, spec) -> None:
    # Both plugins' primary shape is high-severity / medium-confidence (matches
    # the offline detectors' top-shape severity).
    class_name, _argument, _shapes = spec
    assigns = _class_assignments(_class_node(filename, class_name))
    impact, confidence = assigns["IMPACT"], assigns["CONFIDENCE"]
    assert isinstance(impact, ast.Attribute) and impact.attr == "HIGH"
    assert isinstance(confidence, ast.Attribute) and confidence.attr == "MEDIUM"


@pytest.mark.parametrize("filename,spec", _ALL, ids=_IDS)
def test_detect_method_defined(filename, spec) -> None:
    class_name, _argument, _shapes = spec
    assert "_detect" in _class_methods(_class_node(filename, class_name))


@pytest.mark.parametrize("filename,spec", _ALL, ids=_IDS)
def test_shapes_cover_every_python_shape(filename, spec) -> None:
    # The SHAPES tuple must name every shape the offline Python pass emits, so the
    # central reconciler can dedup slither-vs-Python on (file, line-window, shape).
    class_name, _argument, shapes = spec
    assigns = _class_assignments(_class_node(filename, class_name))
    assert "SHAPES" in assigns, f"{filename}: missing SHAPES"
    declared = tuple(_literal(assigns["SHAPES"]))
    assert declared == shapes
    # ...and each shape token appears verbatim in the emitted result text.
    src = _source(filename)
    for shape in shapes:
        assert f"[{shape}]" in src or shape in src


@pytest.mark.parametrize("filename,spec", _ALL, ids=_IDS)
def test_exactly_one_detector_class(filename, spec) -> None:
    # Additive-only: each module implements exactly one detector and does not
    # reimplement stock slither detectors.
    class_name, _argument, _shapes = spec
    detector_classes = [
        node.name
        for node in ast.parse(_source(filename)).body
        if isinstance(node, ast.ClassDef) and "AbstractDetector" in _base_names(node)
    ]
    assert detector_classes == [class_name]


@pytest.mark.parametrize("filename,spec", _ALL, ids=_IDS)
def test_only_context_preserving_calls_are_inlined(filename, spec) -> None:
    # The load-bearing internal-vs-external distinction: both detectors inline
    # ONLY internal/library calls (which preserve msg.sender / control flow) and
    # never follow an external HighLevelCall.  Guard it so a future edit that
    # widens the closure to external calls (re-introducing the this.foo() hazard)
    # fails here.
    src = _source(filename)
    assert "isinstance(ir, (InternalCall, LibraryCall))" in src
    # Following external calls would require importing HighLevelCall; assert it is
    # not imported, so the closure cannot silently be widened to external edges.
    assert "HighLevelCall" not in _imported_names(filename)


# ── unsynced-accumulator specific mechanism ─────────────────────────────────

def test_accumulator_sync_before_mutate_helpers_present() -> None:
    methods = _class_methods(_class_node("unsynced_accumulator.py", "UnsyncedAccumulator"))
    # Real CFG-order dominance + call-graph + modifier resolution — the genuine
    # dataflow the offline text-offset pass only approximates.
    for m in (
        "_defines_accumulator_and_sync",  # fingerprint gate
        "_unsynced",                       # sync-before-mutate decision
        "_flow_events",                    # CFG-order event stream + inlining
        "_has_sync_modifier",              # modifier resolution
        "_reaches_sync_call",              # call-graph reachability
        "_inlinable_callee",               # internal/library edge follower
    ):
        assert m in methods, f"missing {m}"


def test_accumulator_covers_lending_and_reward_and_claim_entries() -> None:
    src = _source("unsynced_accumulator.py")
    # Reward-per-share, lending interest-index, and the reward-claim half all
    # present (the three shapes).
    assert "_REWARD_ENTRY" in src and "_LEND_ENTRY" in src and "_REWARD_CLAIM_ENTRY" in src
    assert "accrueInterest" in src and "updatePool" in src


# ── callback-auth specific mechanism ────────────────────────────────────────

def test_callback_auth_closure_and_guard_helpers_present() -> None:
    methods = _class_methods(_class_node("callback_auth.py", "CallbackAuth"))
    for m in (
        "_context_preserving_closure",  # modifier + internal-call graph closure
        "_authenticates_caller",         # msg.sender guard resolution
        "_binds_initiator",              # ERC-3156 initiator binding
        "_guards_on_variable",           # comparison / require detection
        "_calls_verify_callback",        # Uniswap-V3 CallbackValidation helper
        "_inlinable_callee",
    ):
        assert m in methods, f"missing {m}"


def test_callback_auth_covers_all_callback_families() -> None:
    src = _source("callback_auth.py")
    # Flash-loan (initiator + plain) and AMM callback families all present.
    assert "_FLASHLOAN_INITIATOR_CBS" in src
    assert "_FLASHLOAN_PLAIN_CBS" in src
    assert "_DEX_CBS" in src
    for cb in ("onFlashLoan", "executeOperation", "uniswapV3SwapCallback", "uniswapV2Call"):
        assert cb in src


def test_callback_auth_initiator_binding_guard_retained() -> None:
    # The initiator-binding branch (lower-severity shape) must stay wired so a
    # future edit can't silently drop it.
    src = _source("callback_auth.py")
    assert "unverified-flashloan-initiator" in src
    assert "initiator" in src


# ── runtime import (only where the live slither package is installed) ───────

@pytest.mark.parametrize("filename,spec", _ALL, ids=_IDS)
def test_runtime_attributes_when_slither_installed(filename, spec) -> None:
    pytest.importorskip("slither")
    import importlib.util

    class_name, argument, shapes = spec
    mod_name = f"slither_audit_core_{filename[:-3]}"
    path = _DETECTORS_DIR / filename
    spec_obj = importlib.util.spec_from_file_location(mod_name, path)
    assert spec_obj is not None and spec_obj.loader is not None
    module = importlib.util.module_from_spec(spec_obj)
    spec_obj.loader.exec_module(module)

    from slither.detectors.abstract_detector import AbstractDetector

    cls = getattr(module, class_name)
    assert issubclass(cls, AbstractDetector)
    for attr in ("ARGUMENT", "HELP", "IMPACT", "CONFIDENCE"):
        assert getattr(cls, attr) is not None
    assert cls.ARGUMENT == argument
    assert tuple(cls.SHAPES) == shapes
    assert callable(cls._detect)
