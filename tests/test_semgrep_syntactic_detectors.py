"""Structural validity tests for the pure-syntactic semgrep detectors.

These rules are additive, category-gated, binary-gated complements to three
offline Python detectors whose *whole* logic is syntactic:

  * ``erc20_scan.py``      → semgrep-rules/solidity/token/unchecked-erc20-return.yaml
    shapes ``unchecked-erc20-transfer`` / ``unchecked-erc20-approve``;
  * ``validation_scan.py`` → semgrep-rules/solidity/access-control/input-validation.yaml
    shapes ``missing-zero-address-check`` / ``unbounded-approval``;
  * ``permit_scan.py``     → semgrep-rules/solidity/signature/permit.yaml
    shapes ``permit2-sigtransfer-nonce-not-consumed`` / ``permit2-witness-unbound``
    / ``permit2-allowance-expiration-ignored`` / ``permit-frontrun-dos``.

semgrep is an EXTERNAL binary that is absent in this environment and CI, so
these tests assert the *structure* of the rule YAML, not its execution: that
each file parses, exposes every intended shape id, carries the load-bearing
guard tokens (the mechanisms that structurally replace the Python regex/arity
work — the two-arg ERC-20 arity that excludes ETH sends, the same-variable
``$A != address(0)`` zero-address guard, the full nonce-consumption token set,
the ``witness`` / ``expiration`` binding guards, the parameter-type EIP-2612
discriminator, and the try/catch front-run guard #1071), with correctly-mapped
severity / confidence / bug-class metadata and the Python shape name preserved
for reconciler dedup.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

_RULES_DIR = Path(__file__).resolve().parents[1] / "semgrep-rules" / "solidity"

_TOKEN_FILE = _RULES_DIR / "token" / "unchecked-erc20-return.yaml"
_VALIDATION_FILE = _RULES_DIR / "access-control" / "input-validation.yaml"
_PERMIT_FILE = _RULES_DIR / "signature" / "permit.yaml"

_ALL_FILES = [_TOKEN_FILE, _VALIDATION_FILE, _PERMIT_FILE]

# shape -> (subcategory, severity, confidence, bug-class), mirroring the three
# Python detectors' _META (H/M/L -> ERROR/WARNING/INFO + HIGH/MEDIUM/LOW).
_EXPECTED: dict[str, tuple[str, str, str, str]] = {
    # erc20_scan  (token)
    "unchecked-erc20-transfer": ("token", "WARNING", "MEDIUM", "6.3"),
    "unchecked-erc20-approve": ("token", "INFO", "MEDIUM", "6.3"),
    # validation_scan  (access-control) — no numeric bug-class, tag string used
    "missing-zero-address-check": ("access-control", "WARNING", "MEDIUM", "input-validation"),
    "unbounded-approval": ("access-control", "INFO", "LOW", "input-validation"),
    # permit_scan  (signature)
    "permit2-sigtransfer-nonce-not-consumed": ("signature", "ERROR", "MEDIUM", "9.10"),
    "permit2-witness-unbound": ("signature", "ERROR", "MEDIUM", "9.12"),
    "permit2-allowance-expiration-ignored": ("signature", "WARNING", "MEDIUM", "9.11"),
    "permit-frontrun-dos": ("signature", "WARNING", "MEDIUM", "9.30"),
}

# shapes that carry a numeric [bug-class N.N] marker in the message (the
# input-validation shapes deliberately do not — no numeric class exists).
_NUMERIC_BUGCLASS = {s: bc for s, (_, _, _, bc) in _EXPECTED.items() if bc[0].isdigit()}

# The nonce-consumption guard tokens, mirroring permit_scan._NONCE_CONSUME_RE.
_NONCE_CONSUME_TOKENS = [
    "_useUnorderedNonce",
    "nonceBitmap",
    "_useNonce",
    "_useCheckedNonce",
    "usedNonces",
    "nonces[",
    "bitmap",
]


def _load(path: Path) -> dict:
    assert path.is_file(), f"expected rule file missing: {path}"
    data = yaml.safe_load(path.read_text())
    assert isinstance(data, dict), f"{path.name}: top-level must be a mapping"
    return data


def _all_rules(path: Path) -> list[dict]:
    data = _load(path)
    assert "rules" in data, f"{path.name}: missing 'rules' key"
    rules = data["rules"]
    assert isinstance(rules, list) and rules, f"{path.name}: 'rules' non-empty list"
    return rules


def _rules_by_shape() -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for path in _ALL_FILES:
        for rule in _all_rules(path):
            out.setdefault(rule["metadata"]["shape"], []).append(rule)
    return out


def _rule(shape: str) -> dict:
    match = _rules_by_shape().get(shape, [])
    assert match, f"no rule with shape {shape} found"
    return match[0]


def _pattern_text(rule: dict) -> str:
    """Flatten every pattern string in a rule into one searchable blob."""
    return yaml.safe_dump(rule)


# ── directory / file presence ─────────────────────────────────────────────

@pytest.mark.parametrize("subdir", ["token", "access-control", "signature"])
def test_category_dir_exists(subdir: str):
    assert (_RULES_DIR / subdir).is_dir(), f"semgrep-rules/solidity/{subdir} missing"


@pytest.mark.parametrize("path", _ALL_FILES)
def test_expected_file_present(path: Path):
    assert path.is_file(), f"expected rule file missing: {path}"


@pytest.mark.parametrize("path", _ALL_FILES)
def test_yaml_parses(path: Path):
    _all_rules(path)


# ── common structural contract (every rule) ───────────────────────────────

@pytest.mark.parametrize("path", _ALL_FILES)
def test_every_rule_has_core_fields(path: Path):
    for rule in _all_rules(path):
        assert "id" in rule, f"{path.name}: rule missing 'id'"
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
            assert isinstance(rule["patterns"], list) and rule["patterns"], (
                f"{rule['id']}: empty patterns list"
            )


@pytest.mark.parametrize("path", _ALL_FILES)
def test_every_rule_metadata_complete(path: Path):
    for rule in _all_rules(path):
        meta = rule.get("metadata")
        assert isinstance(meta, dict), f"{rule['id']}: metadata missing"
        assert meta.get("category") == "security", f"{rule['id']}: category"
        assert meta.get("bug-class"), f"{rule['id']}: metadata missing bug-class"
        assert meta.get("confidence"), f"{rule['id']}: metadata missing confidence"
        # preserve the Python detector shape name for reconciler dedup
        assert meta.get("shape"), f"{rule['id']}: metadata missing shape"
        assert meta.get("subcategory"), f"{rule['id']}: metadata missing subcategory"


def test_rule_ids_unique():
    ids = [r["id"] for p in _ALL_FILES for r in _all_rules(p)]
    assert len(ids) == len(set(ids)), f"duplicate rule ids: {ids}"


# ── shape coverage (all eight Python shapes present) ──────────────────────

def test_all_expected_shapes_present():
    shapes = set(_rules_by_shape())
    assert shapes == set(_EXPECTED), (
        f"shape mismatch: missing={set(_EXPECTED) - shapes} extra={shapes - set(_EXPECTED)}"
    )


@pytest.mark.parametrize("shape", sorted(_EXPECTED))
def test_severity_confidence_bugclass(shape: str):
    subcat, sev, conf, bug = _EXPECTED[shape]
    rule = _rule(shape)
    assert rule["severity"] == sev, f"{shape}: severity {rule['severity']} != {sev}"
    assert rule["metadata"]["confidence"] == conf, (
        f"{shape}: confidence {rule['metadata']['confidence']} != {conf}"
    )
    assert str(rule["metadata"]["bug-class"]) == bug, (
        f"{shape}: bug-class {rule['metadata']['bug-class']} != {bug}"
    )
    assert rule["metadata"]["subcategory"] == subcat, (
        f"{shape}: subcategory {rule['metadata']['subcategory']} != {subcat}"
    )


@pytest.mark.parametrize("shape", sorted(_NUMERIC_BUGCLASS))
def test_numeric_bug_class_marker_in_message(shape: str):
    # numeric-class shapes end their message with `[bug-class N.N]`
    marker = f"[bug-class {_NUMERIC_BUGCLASS[shape]}]"
    for rule in _rules_by_shape()[shape]:
        assert marker in rule["message"], f"{rule['id']}: missing {marker}"


def test_input_validation_shapes_carry_no_numeric_marker():
    # no numeric bug-class exists for input-validation (deployment-context
    # precedent): the message must NOT invent a `[bug-class N.N]` marker.
    for shape in ("missing-zero-address-check", "unbounded-approval"):
        for rule in _rules_by_shape()[shape]:
            assert "[bug-class" not in rule["message"], (
                f"{rule['id']}: must not carry a numeric bug-class marker"
            )


# ── erc20 (token) rule specifics ──────────────────────────────────────────

def test_erc20_transfer_is_two_arg_and_excludes_eth_send():
    # The two-argument ERC-20 shape `$T.transfer($TO, $AMT)` structurally
    # excludes the one-argument ETH send `payable(x).transfer($AMT)` — the
    # arity IS the discriminator (no `_top_level_args` count needed).
    rule = _rule("unchecked-erc20-transfer")
    blob = _pattern_text(rule)
    assert "$T.transfer($TO, $AMT)" in blob, "two-arg transfer pattern missing"
    assert "$T.transferFrom($FROM, $TO, $AMT)" in blob, "transferFrom pattern missing"
    # a one-argument transfer sink would re-admit ETH sends — must be absent
    assert ".transfer($AMT)" not in blob, "one-arg transfer re-admits ETH sends"


def test_erc20_transfer_has_return_value_guards():
    # the require-wrapped / result-assigned / returned forms consume the boolean
    rule = _rule("unchecked-erc20-transfer")
    blob = _pattern_text(rule)
    assert "require($T.transfer($TO, $AMT)" in blob, "require guard missing"
    assert "bool $OK = $T.transfer($TO, $AMT)" in blob, "bool-assign guard missing"
    assert "return $T.transfer($TO, $AMT)" in blob, "return guard missing"
    not_patterns = [p for p in rule["patterns"] if "pattern-not" in p]
    assert len(not_patterns) >= 6, f"too few pattern-not guards: {len(not_patterns)}"


def test_erc20_approve_is_two_arg_with_guards():
    rule = _rule("unchecked-erc20-approve")
    blob = _pattern_text(rule)
    assert "$T.approve($SPENDER, $AMT)" in blob, "approve pattern missing"
    assert "require($T.approve($SPENDER, $AMT)" in blob, "require guard missing"


def test_erc20_file_documents_eth_exclusion_and_dedup():
    text = _TOKEN_FILE.read_text()
    assert "ETH send" in text, "ETH-send exclusion rationale must survive edits"
    # dedup overlap with the shipped conditional-unchecked-transfer rule (#1935)
    assert "#1935" in text
    assert "conditional-unchecked-transfer" in text


# ── validation (access-control) rule specifics ────────────────────────────

def test_zero_address_binds_same_variable_guard():
    # semgrep binds `$A` across the param AND the guard, so the pattern-not
    # subtracts only the *same-variable* zero-address check — the mechanism a
    # flat regex cannot express.
    rule = _rule("missing-zero-address-check")
    blob = _pattern_text(rule)
    assert "address $A" in blob, "address param binding missing"
    assert "$A != address(0)" in blob, "same-variable require guard missing"
    assert "$A == address(0)" in blob, "same-variable if-revert guard missing"


def test_zero_address_setter_name_gate():
    rule = _rule("missing-zero-address-check")
    assert any("metavariable-regex" in p for p in rule["patterns"]), (
        "expected a metavariable-regex gating the function name"
    )
    blob = _pattern_text(rule)
    for tok in ("set", "update", "initialize", "configure", "register"):
        assert tok in blob, f"setter-name gate missing prefix: {tok}"


def test_zero_address_covers_constructor():
    # validation_scan also flags constructors storing an address with no guard
    shapes = _rules_by_shape()["missing-zero-address-check"]
    assert any("constructor" in _pattern_text(r) for r in shapes), (
        "constructor variant of missing-zero-address-check missing"
    )


def test_unbounded_approval_covers_all_infinite_values():
    rule = _rule("unbounded-approval")
    blob = _pattern_text(rule)
    for val in ("type(uint256).max", "uint256(-1)", "2 ** 256"):
        assert val in blob, f"infinite-value form missing: {val}"
    # approve-family name gate (approve / safeApprove / forceApprove / _approve)
    assert "safeApprove" in blob and "forceApprove" in blob, "approve family gate missing"
    assert "_approve(" in blob, "internal _approve form missing"


# ── permit (signature) rule specifics ─────────────────────────────────────

def test_permit_nonce_scoped_to_sigtransfer_impls():
    rule = _rule("permit2-sigtransfer-nonce-not-consumed")
    blob = _pattern_text(rule)
    assert "permitTransferFrom" in blob and "permitWitnessTransferFrom" in blob
    assert any("metavariable-regex" in p for p in rule["patterns"]), (
        "expected a metavariable-regex scoping the function name"
    )


@pytest.mark.parametrize("token", _NONCE_CONSUME_TOKENS)
def test_permit_nonce_guard_tokens_present(token: str):
    # every nonce-consumption guard from _NONCE_CONSUME_RE must remain, so a
    # future edit that drops one (re-opening a replay false positive) fails here
    blob = _pattern_text(_rule("permit2-sigtransfer-nonce-not-consumed"))
    assert token in blob, f"missing nonce-consumption guard token: {token}"


def test_permit_nonce_uses_multiple_pattern_not_guards():
    rule = _rule("permit2-sigtransfer-nonce-not-consumed")
    not_patterns = [p for p in rule["patterns"] if "pattern-not" in p]
    assert len(not_patterns) >= 7, f"too few pattern-not guards: {len(not_patterns)}"


def test_permit_witness_scoped_and_binds_witness_guard():
    rule = _rule("permit2-witness-unbound")
    blob = _pattern_text(rule)
    assert "permitWitnessTransferFrom" in blob, "witness rule not scoped to impl"
    # the safe form subtracts a body that hashes the witness into the digest
    assert "witness" in blob, "witness binding guard missing"
    assert "abi.encode" in blob, "abi.encode witness-binding guard missing"


def test_permit_allowance_discriminates_by_param_type():
    # AST discriminates EIP-2612 vs Permit2 by parameter type
    # (PermitSingle / PermitBatch) — the structural EIP-2612 disambiguation.
    rule = _rule("permit2-allowance-expiration-ignored")
    blob = _pattern_text(rule)
    assert "PermitSingle" in blob and "PermitBatch" in blob, "param-type gate missing"
    assert "expiration" in blob, "expiration honoured-guard missing"
    # name-gated to `permit`
    assert any("metavariable-regex" in p for p in rule["patterns"])


def test_permit_frontrun_is_eip2612_seven_arg_call():
    # the 7-arg positional `.permit(owner,spender,value,deadline,v,r,s)` is
    # structurally EIP-2612 (Permit2's struct permit is 3-arg) — retires the
    # _EIP2612_ARGS_RE textual v,r,s / deadline sniff.
    rule = _rule("permit-frontrun-dos")
    blob = _pattern_text(rule)
    assert "$X.permit($OWNER, $SPENDER, $VALUE, $DEADLINE, $V, $R, $S)" in blob, (
        "7-arg EIP-2612 permit call pattern missing"
    )
    # the following "act" statement (ellipsis + $ACT) is the permit-then-act sink
    assert "$ACT" in blob, "following-act sink missing"


def test_permit_frontrun_has_trycatch_guard():
    # #1071: try/catch suppression must be structural (pattern-not-inside),
    # not a textual `\btry\b` scan.
    rule = _rule("permit-frontrun-dos")
    not_inside = [p for p in rule["patterns"] if "pattern-not-inside" in p]
    assert not_inside, "expected a pattern-not-inside try/catch guard"
    blob = _pattern_text(rule)
    assert "try " in blob and "catch" in blob, "try/catch guard tokens missing"


def test_permit_file_documents_dedup_and_fp_rationale():
    text = _PERMIT_FILE.read_text()
    # the try/catch FP-avoidance rationale (#1071) must survive future edits
    assert "#1071" in text
    # nonce-shape overlap with the shipped replay-no-nonce-tracking rule (#1935)
    assert "#1935" in text
    assert "replay-no-nonce-tracking" in text
