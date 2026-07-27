"""Structural validity tests for the dos-griefing semgrep rules.

These rules are an additive, category-gated, binary-gated complement to the
offline Python detector ``dos_scan.py`` (shape ``call-in-loop``). semgrep is an
EXTERNAL binary that is absent in this environment and CI, so these tests assert
the *structure* of the rule YAML, not its execution: that the file parses,
exposes the intended rule id and the ``call-in-loop`` shape, carries the
for/while loop-context filter and every ``_CALL_RE`` sink alternative
(transfer / transferFrom / send / safeTransfer / safeTransferFrom / low-level
call), and carries correctly-mapped severity/confidence/bug-class metadata.

Only the ``call-in-loop`` shape is ported here — ``unbounded-loop`` stays in
``dos_scan.py`` (it needs state-array reasoning, a slither-shaped check), so this
suite deliberately asserts that ``unbounded-loop`` is NOT present.
"""

from __future__ import annotations

from pathlib import Path

import yaml

_RULES_DIR = (
    Path(__file__).resolve().parents[1]
    / "semgrep-rules" / "solidity" / "dos-griefing"
)

_CALL_IN_LOOP_FILE = _RULES_DIR / "external-call-in-loop.yaml"

# The external-call sink method names, mirroring dos_scan._CALL_RE exactly.
_SINK_CALLS = [
    "transfer",
    "transferFrom",
    "send",
    "safeTransfer",
    "safeTransferFrom",
    "call",
]


def _load(path: Path) -> dict:
    assert path.is_file(), f"expected rule file missing: {path}"
    data = yaml.safe_load(path.read_text())
    assert isinstance(data, dict), f"{path.name}: top-level must be a mapping"
    return data


def _all_rules(data: dict) -> list[dict]:
    assert "rules" in data, "missing 'rules' key"
    rules = data["rules"]
    assert isinstance(rules, list) and rules, "'rules' must be a non-empty list"
    return rules


def _pattern_text(rule: dict) -> str:
    """Flatten every pattern string in a rule into one searchable blob."""
    return yaml.safe_dump(rule)


# ── directory / file presence ─────────────────────────────────────────────

def test_dos_griefing_dir_exists():
    assert _RULES_DIR.is_dir(), "semgrep-rules/solidity/dos-griefing not found"


def test_expected_file_present():
    assert _CALL_IN_LOOP_FILE.is_file()


def test_yaml_parses():
    _all_rules(_load(_CALL_IN_LOOP_FILE))


# ── common structural contract (every rule) ───────────────────────────────

def test_every_rule_has_core_fields():
    for rule in _all_rules(_load(_CALL_IN_LOOP_FILE)):
        assert "id" in rule, "rule missing 'id'"
        assert rule.get("message"), f"{rule.get('id')}: empty message"
        assert rule.get("languages") == ["solidity"], (
            f"{rule['id']}: languages must be ['solidity']"
        )
        assert rule.get("severity") in ("ERROR", "WARNING", "INFO"), (
            f"{rule['id']}: unexpected severity {rule.get('severity')}"
        )
        assert rule.get("patterns") or rule.get("pattern"), (
            f"{rule['id']}: no patterns/pattern"
        )
        if rule.get("patterns"):
            assert isinstance(rule["patterns"], list) and rule["patterns"]


def test_every_rule_metadata_complete():
    for rule in _all_rules(_load(_CALL_IN_LOOP_FILE)):
        meta = rule.get("metadata")
        assert isinstance(meta, dict), f"{rule['id']}: metadata missing"
        assert meta.get("bug-class"), f"{rule['id']}: metadata missing bug-class"
        assert meta.get("confidence"), f"{rule['id']}: metadata missing confidence"
        # preserve the Python detector shape name for reconciler dedup
        assert meta.get("shape"), f"{rule['id']}: metadata missing shape"
        assert meta.get("subcategory") == "dos-griefing"
        assert meta.get("category") == "security"


# ── shape coverage (only call-in-loop; unbounded-loop stays in Python) ─────

def test_call_in_loop_shape_present():
    shapes = {
        rule["metadata"]["shape"]
        for rule in _all_rules(_load(_CALL_IN_LOOP_FILE))
    }
    assert shapes == {"call-in-loop"}, shapes


def test_unbounded_loop_not_ported():
    # unbounded-loop needs state-array reasoning; it stays in dos_scan.py.
    blob = "".join(
        _pattern_text(rule) for rule in _all_rules(_load(_CALL_IN_LOOP_FILE))
    )
    assert "unbounded-loop" not in blob


# ── call-in-loop rule specifics ───────────────────────────────────────────

def _call_in_loop_rule() -> dict:
    rules = _all_rules(_load(_CALL_IN_LOOP_FILE))
    match = [r for r in rules if r["metadata"]["shape"] == "call-in-loop"]
    assert match, "no call-in-loop rule found"
    return match[0]


def test_call_in_loop_severity_and_confidence():
    # dos_scan._META["call-in-loop"] = ("high", "medium") -> ERROR / MEDIUM
    rule = _call_in_loop_rule()
    assert rule["severity"] == "ERROR"
    assert rule["metadata"]["confidence"] == "MEDIUM"


def test_call_in_loop_has_loop_context_filter():
    # The mechanism: sink must be inside a for- or while-loop body.
    blob = _pattern_text(_call_in_loop_rule())
    assert "pattern-inside" in blob, "missing pattern-inside loop filter"
    assert "for (...)" in blob, "missing for-loop context"
    assert "while (...)" in blob, "missing while-loop context"


def test_call_in_loop_covers_every_sink():
    # Every _CALL_RE sink method must have a pattern-either alternative.
    blob = _pattern_text(_call_in_loop_rule())
    for sink in _SINK_CALLS:
        assert f".{sink}(" in blob or f".{sink}{{" in blob, (
            f"missing sink alternative for .{sink}("
        )


def test_call_in_loop_covers_value_option_call():
    # The low-level call-with-options sink must be covered. semgrep has no
    # ellipsis form for the Solidity call-options brace, so `$T.call{...}(...)`
    # does not parse and invalidated the whole rule; the option shapes are
    # enumerated instead.
    blob = _pattern_text(_call_in_loop_rule())
    for variant in (
        "$T.call{value: $V}(...)",
        "$T.call{gas: $G}(...)",
        "$T.call(...)",
    ):
        assert variant in blob, f"missing low-level call sink: {variant}"


def test_call_in_loop_uses_pattern_either_for_sinks():
    rule = _call_in_loop_rule()
    # two pattern-either blocks: one for loop context, one for the sinks.
    eithers = [p for p in rule["patterns"] if "pattern-either" in p]
    assert len(eithers) >= 2, f"expected two pattern-either blocks: {len(eithers)}"
    # the sink pattern-either must hold >= 6 alternatives (the _CALL_RE set).
    sink_either = max(eithers, key=lambda e: len(e["pattern-either"]))
    assert len(sink_either["pattern-either"]) >= 6, (
        f"too few sink alternatives: {len(sink_either['pattern-either'])}"
    )


def test_call_in_loop_message_marks_dos_class():
    # dos_scan tags findings with _DASP = "DASP-6 Denial of Service"; preserve
    # that textual anchor so the reconciler can align semgrep-vs-Python.
    rule = _call_in_loop_rule()
    assert "DASP-6" in rule["message"]
    assert str(rule["metadata"]["bug-class"]) == "DASP-6"
