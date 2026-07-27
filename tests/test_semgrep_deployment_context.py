"""Structural validity tests for the deployment-context semgrep rules.

Covers `semgrep-rules/solidity/evm-edge/deployment-context.yaml` (issue #1928):
the additive semgrep complement to the offline Python detector
``context_hazard_scan.py`` (tag ``deployment-context``; shapes
``immutable-in-upgradeable`` and ``tx-gasprice-dependence``). semgrep is an
EXTERNAL binary that is absent in this environment and in CI, so these tests
assert the rule file's *structure* — that every ``context_hazard_scan`` shape is
present and well-formed, that the ``pattern-inside: contract`` scoping which
fixes the file-scope false positive survives, and that severity/confidence map
to the Python floor's ``_META`` — never execution.
"""

from __future__ import annotations

from pathlib import Path

import yaml

_RULE_FILE = (
    Path(__file__).resolve().parents[1]
    / "semgrep-rules" / "solidity" / "evm-edge"
    / "deployment-context.yaml"
)

# The two context_hazard_scan.ContextHazardIssue.shape names, with the Python
# _META (severity, confidence) each maps to → semgrep (severity, confidence).
_EXPECTED_SHAPES = {"immutable-in-upgradeable", "tx-gasprice-dependence"}

_VALID_SEVERITIES = {"ERROR", "WARNING", "INFO"}
_VALID_CONFIDENCE = {"HIGH", "MEDIUM", "LOW"}


def _load() -> dict:
    assert _RULE_FILE.is_file(), f"missing rule file: {_RULE_FILE}"
    doc = yaml.safe_load(_RULE_FILE.read_text())
    assert isinstance(doc, dict), "top-level YAML must be a mapping"
    return doc


def _all_rules() -> list[dict]:
    doc = _load()
    assert "rules" in doc, "rule file must have a top-level `rules` key"
    rules = doc["rules"]
    assert isinstance(rules, list) and rules, "`rules` must be a non-empty list"
    return rules


def _by_shape(shape: str) -> dict:
    match = [r for r in _all_rules() if r.get("metadata", {}).get("shape") == shape]
    assert match, f"no rule found for shape {shape!r}"
    assert len(match) == 1, f"expected exactly one rule for shape {shape!r}"
    return match[0]


def _pattern_text(rule: dict) -> str:
    """Flatten every pattern string in a rule into one searchable blob."""
    return yaml.safe_dump(rule)


# ── directory / file presence ─────────────────────────────────────────────

def test_evm_edge_dir_exists() -> None:
    assert _RULE_FILE.parent.is_dir(), "semgrep-rules/solidity/evm-edge not found"


def test_rule_file_exists_and_parses() -> None:
    rules = _all_rules()
    assert len(rules) == len(_EXPECTED_SHAPES), (
        "expected one rule per context_hazard_scan shape"
    )


# ── common structural contract (every rule) ───────────────────────────────

def test_every_rule_has_core_fields() -> None:
    for rule in _all_rules():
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
        assert rule.get("patterns") or rule.get("pattern"), (
            f"{rid}: needs non-empty `patterns`/`pattern`"
        )
        if rule.get("patterns"):
            assert isinstance(rule["patterns"], list) and rule["patterns"]


def test_every_rule_has_metadata_block() -> None:
    for rule in _all_rules():
        rid = rule["id"]
        meta = rule.get("metadata")
        assert isinstance(meta, dict), f"{rid}: missing metadata block"
        assert meta.get("category"), f"{rid}: metadata.category unset"
        assert meta.get("subcategory") == "deployment-context", (
            f"{rid}: metadata.subcategory must mirror the Python tag"
        )
        # bug-class + confidence set (no numeric bug-class exists for this
        # detector, so it mirrors the Python `_TAG`)
        assert meta.get("bug-class"), f"{rid}: metadata.bug-class unset"
        assert meta.get("confidence") in _VALID_CONFIDENCE, (
            f"{rid}: metadata.confidence must be one of {_VALID_CONFIDENCE}"
        )
        # preserve the Python detector shape name for reconciler dedup
        assert meta.get("shape"), f"{rid}: metadata.shape unset"


def test_ids_and_shapes_unique() -> None:
    rules = _all_rules()
    ids = [r["id"] for r in rules]
    shapes = [r["metadata"]["shape"] for r in rules]
    assert len(ids) == len(set(ids)), "rule ids must be unique"
    assert len(shapes) == len(set(shapes)), "shapes must be unique per rule"


def test_all_context_hazard_shapes_present() -> None:
    shapes = {r.get("metadata", {}).get("shape") for r in _all_rules()}
    assert shapes == _EXPECTED_SHAPES, (
        f"shape coverage mismatch: {shapes} != {_EXPECTED_SHAPES}"
    )


# ── severity / confidence map to the Python _META floor ───────────────────

def test_severity_confidence_map_to_python_floor() -> None:
    """context_hazard_scan._META H/M/L → severity/confidence.

    immutable-in-upgradeable: ("medium", "low") -> WARNING / LOW
    tx-gasprice-dependence:   ("low",    "low") -> INFO / LOW
    """
    immut = _by_shape("immutable-in-upgradeable")
    assert immut["severity"] == "WARNING"
    assert immut["metadata"]["confidence"] == "LOW"

    gas = _by_shape("tx-gasprice-dependence")
    assert gas["severity"] == "INFO"
    assert gas["metadata"]["confidence"] == "LOW"


# ── immutable-in-upgradeable specifics ────────────────────────────────────

def test_immutable_rule_scopes_to_contract() -> None:
    """The FP fix (#1928) is the `pattern-inside: contract` scoping.

    The Python `_UPGRADEABLE_RE` is file-scoped and flags every immutable in a
    file sharing space with an Upgradeable contract. The semgrep rule must scope
    the immutable match to its enclosing contract; drop the scoping and the FP
    returns.
    """
    rule = _by_shape("immutable-in-upgradeable")
    blob = _pattern_text(rule)
    assert "pattern-inside" in blob, "immutable rule must scope with pattern-inside"
    assert "contract $C" in blob, "pattern-inside must be a contract scope"
    # the immutable declaration itself
    assert "immutable" in blob


def test_immutable_rule_covers_upgradeable_and_initializer_contexts() -> None:
    rule = _by_shape("immutable-in-upgradeable")
    blob = _pattern_text(rule)
    # context 1: inherits an *Upgradeable / Initializable base
    assert "Upgradeable" in blob and "Initializable" in blob
    # context 1 binds the base via metavariable-regex
    assert "metavariable: $BASE" in blob or "$BASE" in blob
    # context 2: proxy initializer call marker `__…_init`
    assert "__\\w+_init" in blob or "__" in blob


def test_immutable_rule_covers_visibility_variants() -> None:
    # A state-variable *declaration* has no parseable semgrep pattern form for
    # Solidity — `$T immutable $N;` and every visibility variant were rejected,
    # invalidating the rule and taking the evm-edge ruleset down with it. The
    # declaration is matched by regex now; assert that regex still covers every
    # visibility variant.
    import re as _re

    blob = _pattern_text(_by_shape("immutable-in-upgradeable"))
    pattern = next(
        (ln.split("pattern-regex:", 1)[1].strip().strip("'\"")
         for ln in blob.splitlines() if "pattern-regex:" in ln),
        "",
    )
    assert pattern, "immutable declaration must be covered by a pattern-regex"
    rx = _re.compile(pattern)
    for decl in (
        "    address immutable feed;",
        "    address public immutable feed;",
        "    address private immutable feed;",
        "    address internal immutable feed = msg.sender;",
    ):
        assert rx.search(decl), f"regex misses immutable variant: {decl.strip()}"


# ── tx-gasprice-dependence specifics ──────────────────────────────────────

def test_gasprice_rule_covers_comparison_and_arithmetic() -> None:
    blob = _pattern_text(_by_shape("tx-gasprice-dependence"))
    assert "tx.gasprice" in blob
    # comparison context (both directions)
    assert "tx.gasprice < $X" in blob
    assert "$X < tx.gasprice" in blob
    # arithmetic context
    assert "tx.gasprice * $X" in blob
    assert "$X / tx.gasprice" in blob


def test_gasprice_rule_has_no_bare_assignment_pattern() -> None:
    """Preserve the Python floor's read-is-safe FP guard.

    A bare `= tx.gasprice` (single-equals assignment) alternative would flag a
    plain read into a local, which the Python `_GASPRICE_USE_RE` deliberately
    leaves alone. Ensure no rule pattern matches a lone assignment. (`== …`
    comparisons are fine — those are a genuine dependence.)
    """
    for rule in _all_rules():
        for pat in rule.get("patterns", []):
            either = pat.get("pattern-either") if isinstance(pat, dict) else None
            if not either:
                continue
            for alt in either:
                p = alt.get("pattern") if isinstance(alt, dict) else None
                if isinstance(p, str) and "tx.gasprice" in p:
                    # collapse `==`/`!=`/`<=`/`>=` before checking for a lone `=`
                    stripped = (
                        p.replace("==", "").replace("!=", "")
                        .replace("<=", "").replace(">=", "")
                    )
                    assert "=" not in stripped, (
                        f"bare assignment pattern re-opens the read-is-safe FP: {p}"
                    )


# ── message hygiene ───────────────────────────────────────────────────────

def test_messages_carry_no_spurious_bug_class_marker() -> None:
    """Issue #1928 gives no bug-class number, so no `[bug-class N.N]` marker.

    (Guards against a copy-paste of a numbered marker from a sibling rule.)
    """
    import re
    for rule in _all_rules():
        assert not re.search(r"\[bug-class \d", rule["message"]), (
            f"{rule['id']}: message carries a bug-class marker the issue never gave"
        )
