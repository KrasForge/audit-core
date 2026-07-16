"""Structural validity tests for the ERC-3009 signature semgrep rules.

These rules are an additive, category-gated, binary-gated complement to the
offline Python detector ``erc3009_scan.py`` (shapes
``erc3009-transferwithauth-frontrunnable`` / ``erc3009-auth-not-consumed`` /
``erc3009-missing-validity-window``). semgrep is an EXTERNAL binary that is
absent in this environment and CI, so these tests assert the *structure* of the
rule YAML, not its execution: that the file parses, exposes every intended
shape id, carries the receiver-qualified call pattern (the mechanism that
structurally distinguishes the CALL from the definition), the try/catch guard
(#1071), the full nonce-consumption guard-token set, and the ``now`` /
``block.timestamp`` validity-window alias handling (#1076), with
correctly-mapped severity / confidence / bug-class metadata and the Python
shape name preserved for reconciler dedup.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

_RULES_DIR = (
    Path(__file__).resolve().parents[1]
    / "semgrep-rules" / "solidity" / "signature"
)

_ERC3009_FILE = _RULES_DIR / "erc3009-authorization.yaml"

# The three erc3009_scan shapes, mirroring erc3009_scan._META keys exactly.
_SHAPES = {
    "erc3009-transferwithauth-frontrunnable",
    "erc3009-auth-not-consumed",
    "erc3009-missing-validity-window",
}

# H/M/L -> (severity, confidence) mirroring erc3009_scan._META.
_EXPECTED = {
    "erc3009-transferwithauth-frontrunnable": ("WARNING", "MEDIUM"),  # M/M
    "erc3009-auth-not-consumed": ("ERROR", "MEDIUM"),                 # H/M
    "erc3009-missing-validity-window": ("WARNING", "MEDIUM"),         # M/M
}

# The nonce-consumption guard tokens, mirroring erc3009_scan._NONCE_CONSUME_RE.
# Each must survive in an auth-not-consumed pattern-not so a future edit that
# drops a guard re-opens a false positive and fails this test.
_NONCE_CONSUME_TOKENS = [
    "_authorizationStates",
    "authorizationState(",
    "_markAuthorizationAsUsed",
    "usedAuthorizations",
    "_authStates",
    "_useCheckedNonce",
    "nonces[",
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


def _rules() -> list[dict]:
    return _all_rules(_load(_ERC3009_FILE))


def _rule(shape: str) -> dict:
    match = [r for r in _rules() if r["metadata"]["shape"] == shape]
    assert match, f"no rule with shape {shape} found"
    return match[0]


def _pattern_text(rule: dict) -> str:
    """Flatten every pattern string in a rule into one searchable blob."""
    return yaml.safe_dump(rule)


# ── directory / file presence ─────────────────────────────────────────────

def test_signature_dir_exists():
    assert _RULES_DIR.is_dir(), "semgrep-rules/solidity/signature not found"


def test_expected_file_present():
    assert _ERC3009_FILE.is_file()


def test_yaml_parses():
    _all_rules(_load(_ERC3009_FILE))


# ── common structural contract (every rule) ───────────────────────────────

def test_every_rule_has_core_fields():
    for rule in _rules():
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
    for rule in _rules():
        meta = rule.get("metadata")
        assert isinstance(meta, dict), f"{rule['id']}: metadata missing"
        assert meta.get("category"), f"{rule['id']}: metadata missing category"
        assert meta.get("bug-class"), f"{rule['id']}: metadata missing bug-class"
        assert meta.get("confidence"), f"{rule['id']}: metadata missing confidence"
        # preserve the Python detector shape name for reconciler dedup
        assert meta.get("shape"), f"{rule['id']}: metadata missing shape"
        assert meta.get("subcategory") == "signature", (
            f"{rule['id']}: subcategory must be 'signature'"
        )


def test_id_matches_shape():
    # dedup key: the semgrep id must equal the Python shape it ports so the
    # reconciler can dedup on (file, line-window, shape).
    for rule in _rules():
        assert rule["id"] == rule["metadata"]["shape"], (
            f"{rule['id']}: id must equal metadata.shape"
        )


# ── shape coverage (all three erc3009_scan shapes present) ────────────────

def test_all_shapes_present():
    shapes = {rule["metadata"]["shape"] for rule in _rules()}
    assert shapes == _SHAPES, shapes


@pytest.mark.parametrize("shape", sorted(_SHAPES))
def test_severity_confidence_bugclass(shape: str):
    rule = _rule(shape)
    exp_sev, exp_conf = _EXPECTED[shape]
    assert rule["severity"] == exp_sev, (
        f"{shape}: severity {rule['severity']} != {exp_sev}"
    )
    assert rule["metadata"]["confidence"] == exp_conf, (
        f"{shape}: confidence {rule['metadata']['confidence']} != {exp_conf}"
    )
    assert str(rule["metadata"]["bug-class"]) == "11.1", (
        f"{shape}: bug-class {rule['metadata']['bug-class']} != 11.1"
    )


@pytest.mark.parametrize("shape", sorted(_SHAPES))
def test_bug_class_marker_in_message(shape: str):
    assert "[bug-class 11.1]" in _rule(shape)["message"]


# ── frontrunnable rule specifics ──────────────────────────────────────────

def test_frontrunnable_is_receiver_qualified_call():
    # The receiver-qualified `$X.transferWithAuthorization(...)` matches the
    # CALL, never the `function transferWithAuthorization` definition — this is
    # the mechanism that deletes the Python call-vs-definition disambiguation.
    rule = _rule("erc3009-transferwithauth-frontrunnable")
    blob = _pattern_text(rule)
    assert ".transferWithAuthorization(" in blob, "member-call pattern missing"
    # must NOT re-introduce the definition match
    assert "function transferWithAuthorization" not in blob, (
        "frontrunnable must match the call, not the definition"
    )


def test_frontrunnable_has_trycatch_guard():
    # #1071: try/catch suppression must be structural (pattern-not-inside),
    # not a textual `\btry\b` scan. Assert both the operator and the try token.
    rule = _rule("erc3009-transferwithauth-frontrunnable")
    patterns = rule["patterns"]
    not_inside = [p for p in patterns if "pattern-not-inside" in p]
    assert not_inside, "expected a pattern-not-inside try/catch guard"
    blob = _pattern_text(rule)
    assert "try " in blob and "catch" in blob, "try/catch guard tokens missing"


# ── auth-not-consumed rule specifics ──────────────────────────────────────

def test_auth_not_consumed_scoped_to_impl_functions():
    rule = _rule("erc3009-auth-not-consumed")
    blob = _pattern_text(rule)
    # scoped to the ERC-3009 implementation entrypoints via metavariable-regex
    assert "transferWithAuthorization" in blob
    assert "receiveWithAuthorization" in blob
    assert any("metavariable-regex" in p for p in rule["patterns"]), (
        "expected a metavariable-regex scoping the function name"
    )


@pytest.mark.parametrize("token", _NONCE_CONSUME_TOKENS)
def test_auth_not_consumed_guard_tokens_present(token: str):
    # Every nonce-consumption guard from _NONCE_CONSUME_RE must remain, so a
    # future edit that drops one (re-opening a false positive) fails here.
    blob = _pattern_text(_rule("erc3009-auth-not-consumed"))
    assert token in blob, f"missing nonce-consumption guard token: {token}"


def test_auth_not_consumed_uses_pattern_not_guards():
    rule = _rule("erc3009-auth-not-consumed")
    not_patterns = [p for p in rule["patterns"] if "pattern-not" in p]
    assert len(not_patterns) >= 7, f"too few pattern-not guards: {len(not_patterns)}"


# ── missing-validity-window rule specifics ────────────────────────────────

def test_missing_validity_window_covers_both_timestamp_aliases():
    # #1076: canonical USDC FiatTokenV2 (solc 0.6) uses the `now` alias, so the
    # guard must recognise both block.timestamp AND now, else a false positive.
    blob = _pattern_text(_rule("erc3009-missing-validity-window"))
    assert "block.timestamp" in blob, "missing block.timestamp guard"
    assert "now >" in blob or "now <" in blob or "< now" in blob, (
        "missing `now` alias guard (#1076)"
    )


def test_missing_validity_window_uses_pattern_not_guards():
    rule = _rule("erc3009-missing-validity-window")
    not_patterns = [p for p in rule["patterns"] if "pattern-not" in p]
    assert not_patterns, "expected pattern-not window guards"


# ── rationale tokens survive future edits ─────────────────────────────────

def test_rationale_markers_present_in_file():
    # The FP-avoidance rationale (#1071 try/catch, #1076 now-alias) must survive
    # future edits, mirroring the mev-ordering #1067 guard-token test.
    text = _ERC3009_FILE.read_text()
    assert "#1071" in text
    assert "#1076" in text
