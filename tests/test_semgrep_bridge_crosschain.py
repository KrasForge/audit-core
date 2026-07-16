"""Structural validity tests for the cross-chain bridge semgrep rules.

Covers `semgrep-rules/solidity/bridge/crosschain-receive-unverified.yaml`
(issue #1927): the additive semgrep complement to the offline `bridge_scan.py`
Python floor.  semgrep is an *external* binary that is absent in this
environment and in CI, so these tests assert the rule file's **structure** —
that every `bridge_scan` shape is present and well-formed — never execution.
"""

from __future__ import annotations

from pathlib import Path

import yaml

_RULE_FILE = (
    Path(__file__).resolve().parents[1]
    / "semgrep-rules" / "solidity" / "bridge"
    / "crosschain-receive-unverified.yaml"
)

# The seven bridge_scan.BridgeIssue.shape names this rule file must cover.
_EXPECTED_SHAPES = {
    "untrusted-remote",
    "blocking-receive",
    "layerzero-unverified-peer",
    "ccip-unverified-source",
    "wormhole-unverified-emitter",
    "wormhole-vaa-replay",
    "hyperlane-unverified-origin",
}

_VALID_SEVERITIES = {"ERROR", "WARNING", "INFO"}
_VALID_CONFIDENCE = {"HIGH", "MEDIUM", "LOW"}


def _load_rules() -> list[dict]:
    doc = yaml.safe_load(_RULE_FILE.read_text())
    assert isinstance(doc, dict), "top-level YAML must be a mapping"
    assert "rules" in doc, "rule file must have a top-level `rules` key"
    rules = doc["rules"]
    assert isinstance(rules, list) and rules, "`rules` must be a non-empty list"
    return rules


def test_rule_file_exists_and_parses() -> None:
    assert _RULE_FILE.is_file(), f"missing rule file: {_RULE_FILE}"
    rules = _load_rules()
    assert len(rules) == len(_EXPECTED_SHAPES), (
        "expected one rule per bridge_scan shape"
    )


def test_every_rule_has_required_fields() -> None:
    for rule in _load_rules():
        rid = rule.get("id")
        assert rid, "each rule needs a non-empty `id`"
        assert rule.get("message"), f"{rid}: missing `message`"
        assert rule.get("languages") == ["solidity"], (
            f"{rid}: languages must be ['solidity']"
        )
        assert rule.get("severity") in _VALID_SEVERITIES, (
            f"{rid}: severity must be one of {_VALID_SEVERITIES}"
        )
        # non-empty match logic: either `patterns` or a bare `pattern`
        has_patterns = bool(rule.get("patterns")) or bool(rule.get("pattern"))
        assert has_patterns, f"{rid}: needs non-empty `patterns`/`pattern`"


def test_every_rule_has_metadata_block() -> None:
    for rule in _load_rules():
        rid = rule["id"]
        meta = rule.get("metadata")
        assert isinstance(meta, dict), f"{rid}: missing metadata block"
        assert meta.get("category"), f"{rid}: metadata.category unset"
        assert meta.get("subcategory") == "bridge", (
            f"{rid}: metadata.subcategory must be 'bridge'"
        )
        assert meta.get("bug-class"), f"{rid}: metadata.bug-class unset"
        assert meta.get("confidence") in _VALID_CONFIDENCE, (
            f"{rid}: metadata.confidence must be one of {_VALID_CONFIDENCE}"
        )


def test_all_bridge_scan_shapes_present() -> None:
    shapes = {r.get("metadata", {}).get("shape") for r in _load_rules()}
    assert shapes == _EXPECTED_SHAPES, (
        f"shape coverage mismatch: {shapes} != {_EXPECTED_SHAPES}"
    )


def test_shape_and_id_are_unique() -> None:
    rules = _load_rules()
    ids = [r["id"] for r in rules]
    shapes = [r["metadata"]["shape"] for r in rules]
    assert len(ids) == len(set(ids)), "rule ids must be unique"
    assert len(shapes) == len(set(shapes)), "shapes must be unique per rule"


def test_message_carries_bug_class_tag() -> None:
    for rule in _load_rules():
        rid = rule["id"]
        msg = rule["message"]
        assert "[bug-class " in msg, f"{rid}: message missing [bug-class N.N]"
        # the bug-class in the message must match the metadata bug-class
        bc = rule["metadata"]["bug-class"]
        assert f"[bug-class {bc}]" in msg, (
            f"{rid}: message bug-class does not match metadata ({bc})"
        )


def test_severity_confidence_map_to_python_floor() -> None:
    """High-impact shapes are ERROR/MEDIUM; blocking-receive stays WARNING/LOW.

    Mirrors the bridge_scan._META H/M/L → severity/confidence mapping.
    """
    by_shape = {r["metadata"]["shape"]: r for r in _load_rules()}
    for shape in _EXPECTED_SHAPES - {"blocking-receive"}:
        assert by_shape[shape]["severity"] == "ERROR", (
            f"{shape}: high-impact shape should map to ERROR"
        )
        assert by_shape[shape]["metadata"]["confidence"] == "MEDIUM"
    blocking = by_shape["blocking-receive"]
    assert blocking["severity"] == "WARNING"
    assert blocking["metadata"]["confidence"] == "LOW"


def test_guard_tokens_present() -> None:
    """Guard tokens must survive future edits (drop one → the shape leaks).

    Asserts the load-bearing pattern-not guard/type tokens appear verbatim,
    so removing a negation or a typed-parameter binding fails the suite.
    """
    text = _RULE_FILE.read_text()
    for token in (
        "_getPeerOrRevert",          # untrusted-remote / layerzero peer guard
        "sourceChainSelector",       # ccip allowlist guard
        "Origin",                    # layerzero v2 typed-param binding
        "Any2EVMMessage",            # ccip typed-param binding
        "parseAndVerifyVM",          # wormhole VAA consumer surface
        "emitterAddress",            # wormhole emitter allowlist guard
        "excessivelySafeCall",       # blocking-receive isolation guard
        "onlyMailbox",               # hyperlane mailbox gate guard
        "_mustHaveRemoteRouter",     # hyperlane remote-router guard
        "pattern-not",               # every shape is a guard-absent negation
    ):
        assert token in text, f"guard/binding token missing: {token}"
