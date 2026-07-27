"""Structural validity tests for the mev-ordering semgrep rules.

These rules are an additive, category-gated, binary-gated complement to the
offline Python detector ``mev_scan.py`` (shapes ``missing-slippage`` /
``unprotected-deadline``). semgrep is an EXTERNAL binary that is absent in this
environment and CI, so these tests assert the *structure* of the rule YAML, not
its execution: that each file parses, exposes the intended rule ids/shapes,
carries the per-router positional patterns (the mechanism that structurally
eliminates the ``sqrtPriceLimitX96`` false positive, #1067), the named-field
alternatives, and correctly-mapped severity/confidence/bug-class metadata.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

_RULES_DIR = (
    Path(__file__).resolve().parents[1]
    / "semgrep-rules" / "solidity" / "mev-ordering"
)

_SLIPPAGE_FILE = _RULES_DIR / "zero-slippage-bound.yaml"
_DEADLINE_FILE = _RULES_DIR / "unprotected-deadline.yaml"

# The 13 router signatures that carry a positional minimum-out / slippage bound,
# mirroring mev_scan._MIN_OUT_ARG_INDEX exactly.
_ROUTER_SIGNATURES = [
    "swapExactTokensForTokens",
    "swapExactTokensForETH",
    "swapExactTokensForTokensSupportingFeeOnTransferTokens",
    "swapExactTokensForETHSupportingFeeOnTransferTokens",
    "swapExactETHForTokens",
    "swapExactETHForTokensSupportingFeeOnTransferTokens",
    "swapTokensForExactTokens",
    "swapTokensForExactETH",
    "addLiquidity",
    "addLiquidityETH",
    "removeLiquidity",
    "removeLiquidityETH",
    "removeLiquidityETHSupportingFeeOnTransferTokens",
]

# The named minimum-out struct fields, mirroring mev_scan._MIN_OUT_FIELD_RE.
_NAMED_MIN_OUT_FIELDS = [
    "amountOutMinimum",
    "amountOutMin",
    "minAmountOut",
    "minReturn",
    "minReturnAmount",
    "minOut",
    "minTokensOut",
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

def test_mev_ordering_dir_exists():
    assert _RULES_DIR.is_dir(), "semgrep-rules/solidity/mev-ordering not found"


def test_expected_files_present():
    assert _SLIPPAGE_FILE.is_file()
    assert _DEADLINE_FILE.is_file()


@pytest.mark.parametrize("path", [_SLIPPAGE_FILE, _DEADLINE_FILE])
def test_yaml_parses(path: Path):
    _all_rules(_load(path))


# ── common structural contract (every rule) ───────────────────────────────

@pytest.mark.parametrize("path", [_SLIPPAGE_FILE, _DEADLINE_FILE])
def test_every_rule_has_core_fields(path: Path):
    for rule in _all_rules(_load(path)):
        assert "id" in rule, f"{path.name}: rule missing 'id'"
        assert rule.get("message"), f"{rule.get('id')}: empty message"
        assert rule.get("languages") == ["solidity"], (
            f"{rule['id']}: languages must be ['solidity']"
        )
        assert rule.get("severity") in ("ERROR", "WARNING", "INFO"), (
            f"{rule['id']}: unexpected severity {rule.get('severity')}"
        )
        # non-empty patterns / pattern
        assert rule.get("patterns") or rule.get("pattern"), (
            f"{rule['id']}: no patterns/pattern"
        )
        if rule.get("patterns"):
            assert isinstance(rule["patterns"], list) and rule["patterns"]


@pytest.mark.parametrize("path", [_SLIPPAGE_FILE, _DEADLINE_FILE])
def test_every_rule_metadata_complete(path: Path):
    for rule in _all_rules(_load(path)):
        meta = rule.get("metadata")
        assert isinstance(meta, dict), f"{rule['id']}: metadata missing"
        assert meta.get("bug-class"), f"{rule['id']}: metadata missing bug-class"
        assert meta.get("confidence"), f"{rule['id']}: metadata missing confidence"
        # preserve the Python detector shape name for reconciler dedup
        assert meta.get("shape"), f"{rule['id']}: metadata missing shape"
        assert meta.get("subcategory") == "mev-ordering"


# ── shape coverage (both mev_scan shapes present) ─────────────────────────

def test_both_shapes_present():
    shapes = set()
    for path in (_SLIPPAGE_FILE, _DEADLINE_FILE):
        for rule in _all_rules(_load(path)):
            shapes.add(rule["metadata"]["shape"])
    assert shapes == {"missing-slippage", "unprotected-deadline"}, shapes


# ── missing-slippage rule specifics ───────────────────────────────────────

def _slippage_rule() -> dict:
    rules = _all_rules(_load(_SLIPPAGE_FILE))
    match = [r for r in rules if r["metadata"]["shape"] == "missing-slippage"]
    assert match, "no missing-slippage rule found"
    return match[0]


def test_missing_slippage_severity_and_confidence():
    # Python _META: ("high", "medium") -> ERROR / MEDIUM
    rule = _slippage_rule()
    assert rule["severity"] == "ERROR"
    assert rule["metadata"]["confidence"] == "MEDIUM"
    assert str(rule["metadata"]["bug-class"]) == "9.1"


def test_missing_slippage_covers_all_router_signatures():
    blob = _pattern_text(_slippage_rule())
    for sig in _ROUTER_SIGNATURES:
        assert sig in blob, f"missing positional pattern for router {sig}"


def test_missing_slippage_covers_named_fields():
    # The named-field alternatives are matched by `pattern-regex`, not
    # `pattern`: a bare `field: value` is not a parseable Solidity expression,
    # and expressing it as a `pattern` made semgrep reject the whole rule (so
    # the entire mev-ordering ruleset silently contributed nothing). Assert the
    # field is covered, without prescribing which mechanism covers it.
    blob = _pattern_text(_slippage_rule())
    for field in _NAMED_MIN_OUT_FIELDS:
        assert field in blob, f"missing named-field coverage for {field}"


def test_missing_slippage_uses_pattern_either():
    rule = _slippage_rule()
    # positional + named-field alternatives live under a single pattern-either
    either = [p for p in rule["patterns"] if "pattern-either" in p]
    assert either, "expected a pattern-either block"
    alts = either[0]["pattern-either"]
    # 18 positional router alternatives (13 signatures, with 2 min-out indices
    # on the 5 liquidity sigs) + 1 regex alternative covering all 7 named
    # fields — the 7 named fields cannot be separate `pattern:` entries, see
    # test_missing_slippage_covers_named_fields.
    assert len(alts) >= 19, f"too few alternatives: {len(alts)}"


def test_missing_slippage_documents_sqrtpricelimit_fp_guard():
    # The FP-avoidance rationale (#1067) must survive future edits: the
    # per-signature positional design is what keeps V3-core sqrtPriceLimitX96
    # from matching. Assert the guard tokens remain in the file.
    text = _SLIPPAGE_FILE.read_text()
    assert "sqrtPriceLimitX96" in text
    assert "#1067" in text


def test_missing_slippage_has_no_generic_zero_swap_pattern():
    # Guard: a bare `.swap(...)` positional pattern would re-introduce the
    # V3-core sqrtPriceLimitX96 false positive. Ensure no alternative matches
    # the low-level `.swap(` sink.
    blob = _pattern_text(_slippage_rule())
    assert ".swap(" not in blob, "generic .swap( pattern re-opens #1067"


# ── unprotected-deadline rule specifics ───────────────────────────────────

def _deadline_rule() -> dict:
    rules = _all_rules(_load(_DEADLINE_FILE))
    match = [r for r in rules if r["metadata"]["shape"] == "unprotected-deadline"]
    assert match, "no unprotected-deadline rule found"
    return match[0]


def test_unprotected_deadline_severity_and_confidence():
    # Python _META: ("medium", "medium") -> WARNING / MEDIUM
    rule = _deadline_rule()
    assert rule["severity"] == "WARNING"
    assert rule["metadata"]["confidence"] == "MEDIUM"
    assert str(rule["metadata"]["bug-class"]) == "9.4"


def test_unprotected_deadline_positional_and_named():
    blob = _pattern_text(_deadline_rule())
    # positional block.timestamp in a swap-family call
    assert "block.timestamp" in blob
    # the swap-family metavariable-regex mirrors mev_scan._SWAP_RE
    assert "swap" in blob and "addLiquidity" in blob and "removeLiquidity" in blob
    # named struct field
    # named-field alternative is a `pattern-regex` (a bare `field: value` does
    # not parse as Solidity and invalidated the rule when written as `pattern`)
    assert "deadline" in blob


def test_unprotected_deadline_bug_class_marker_in_message():
    assert "[bug-class 9.4]" in _deadline_rule()["message"]


def test_missing_slippage_bug_class_marker_in_message():
    assert "[bug-class 9.1]" in _slippage_rule()["message"]
