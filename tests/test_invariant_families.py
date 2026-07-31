"""Structural invariant families (#3306)."""
from __future__ import annotations

from audit_core.phases.p5_dynamic_analysis.invariant_families import (
    derive,
    extract_facts,
    families_for,
)

LEDGER = "mapping(address => mapping(address => uint256)) public routerBalances;"
LIST = "mapping(address => uint256[]) public activeTransactionBlocks;"


def _src(*bits: str) -> str:
    return "contract T {\n" + "\n".join(bits) + "\n}\n"


class TestFactExtraction:
    def test_nested_ledger_mapping(self):
        assert extract_facts(_src(LEDGER)).ledgers == ("routerBalances",)

    def test_flat_ledger_mapping(self):
        f = extract_facts(_src("mapping(address => uint256) public bal;"))
        assert f.ledgers == ("bal",)

    def test_per_holder_list(self):
        assert extract_facts(_src(LIST)).per_holder_lists == (
            "activeTransactionBlocks",
        )

    def test_custody_requires_value_evidence(self):
        assert not extract_facts(_src(LEDGER)).custodies_value
        assert extract_facts(_src(LEDGER, "IERC20 t;")).custodies_value


class TestAllowanceNarrowing:
    """Only an approval to a CALLER-chosen spender is a residual-capability surface."""

    def test_caller_chosen_spender_qualifies(self):
        src = _src(
            LEDGER, "IERC20 t;",
            "function f(address spender, uint256 a) external {",
            "  token.approve(spender, a);",
            "}",
        )
        assert extract_facts(src).grants_allowance

    def test_struct_field_from_calldata_qualifies(self):
        src = _src(
            LEDGER, "IERC20 t;",
            "function fulfill(TransactionData calldata txData) external {",
            "  LibERC20.approve(txData.receivingAssetId, txData.callTo, 1);",
            "}",
        )
        assert extract_facts(src).grants_allowance

    def test_fixed_spender_does_not_qualify(self):
        # The regression this guards: asserting `allowance == 0` on a protocol
        # that holds a deliberate standing approval fails on CORRECT code. Before
        # narrowing, this family fired on 73% of the corpus; after, 21%.
        src = _src(
            LEDGER, "IERC20 t;", "address immutable router;",
            "function init() external {",
            "  token.approve(router, type(uint256).max);",
            "}",
        )
        assert not extract_facts(src).grants_allowance


class TestFamilies:
    def test_solvency_is_a_ground_term_foundry_can_assert(self):
        # specir_lower refuses a quantified property on the assertion backends,
        # and Foundry is the only backend that runs by default — so the family
        # must be ground, over a handler-maintained aggregate.
        _, fams = derive(_src(LEDGER, "IERC20 t;"))
        solv = next(f for f in fams if f.id == "fam-solvency")
        assert solv.expression.startswith("assert(")
        assert "ledgerTotal" in solv.expression
        assert "forall" not in solv.expression
        assert solv.handler_accessors

    def test_bounded_growth_binds_to_the_real_list(self):
        _, fams = derive(_src(LEDGER, LIST, "IERC20 t;"))
        g = next(f for f in fams if f.id == "fam-bounded-growth")
        assert g.bound_to == ("activeTransactionBlocks",)
        assert g.expression

    def test_no_families_without_structure(self):
        assert families_for(extract_facts(_src("uint256 x;"))) == []

    def test_ledger_without_custody_yields_no_solvency(self):
        _, fams = derive(_src(LEDGER))
        assert not any(f.id == "fam-solvency" for f in fams)

    def test_monotonicity_family_is_deliberately_not_shipped(self):
        # `ledgerTotal() <= old(ledgerTotal())` asserts the ledger never grows,
        # which any deposit violates — it would fail on correct code. Withheld
        # until it can be expressed guarded (Scribble/Certora).
        _, fams = derive(_src(LEDGER, LIST, "IERC20 t;"))
        assert not any(f.id == "fam-ledger-conserved" for f in fams)
