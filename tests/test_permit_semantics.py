"""One predicate for "does this permit enforce its deadline". (#3502)

`erc_compliance` and `value_flow_scan` each carried their own answer, both
required the literal word `deadline` and the comparison written
`block.timestamp > deadline`, and both therefore asserted the same false claim
about `require(d >= block.timestamp, 'erc2612 expired deadline')` -- at two
different severities.
"""

from __future__ import annotations

from audit_core.phases.p1_fingerprinting.permit_semantics import (
    enforces_deadline,
    permit_functions,
    timestamp_comparisons,
)


class TestTimestampComparisons:
    def test_either_operand_order(self):
        assert timestamp_comparisons("require(d >= block.timestamp);") == ["d"]
        assert timestamp_comparisons("if (block.timestamp > deadline)") == ["deadline"]

    def test_member_and_index_operands_survive_whole(self):
        assert timestamp_comparisons("o.deadline < block.timestamp") == ["o.deadline"]
        assert timestamp_comparisons(
            "block.timestamp <= orders[i].expiry") == ["orders[i].expiry"]

    def test_a_timestamp_only_expression_yields_nothing(self):
        assert timestamp_comparisons("block.timestamp == block.timestamp") == []

    def test_no_comparison_yields_nothing(self):
        assert timestamp_comparisons("uint256 t = block.timestamp;") == []
        assert timestamp_comparisons("") == []


class TestPermitFunctions:
    def test_parameters_and_body_are_recovered(self):
        src = ("function permit(address owner, uint256 d) external {\n"
               "    if (true) { revert(); }\n"
               "    nonces[owner]++;\n"
               "}\n")
        (params, body), = permit_functions(src, "permit")
        assert params == ["owner", "d"]
        # Brace-balanced: the nested block must not truncate the body.
        assert "nonces[owner]++" in body

    def test_an_interface_declaration_has_no_body(self):
        assert permit_functions("function permit(address o) external;", "permit") == []

    def test_an_unnamed_parameter_binds_nothing(self):
        (params, _), = permit_functions("function permit(uint256) external {}", "permit")
        assert params == []

    def test_a_multiline_signature_is_handled(self):
        src = ("function permit(\n    address owner,\n    uint256 deadline\n"
               ") external {\n    x = 1;\n}\n")
        (params, body), = permit_functions(src, "permit")
        assert params == ["owner", "deadline"]
        assert "x = 1" in body


class TestEnforcesDeadline:
    REPORTED = ("function permit(address o, address s, uint256 a, uint256 d,\n"
                "                uint8 v, bytes32 r, bytes32 sg) external {\n"
                "    require(d >= block.timestamp, 'erc2612 expired deadline');\n"
                "}\n")

    def test_the_reported_shape(self):
        assert enforces_deadline(self.REPORTED) is True

    def test_the_canonical_shape(self):
        assert enforces_deadline(
            "function permit(uint256 deadline) external {\n"
            "    require(block.timestamp <= deadline);\n}\n") is True

    def test_no_check_at_all(self):
        assert enforces_deadline(
            "function permit(uint256 d) external { nonces[o]++; }") is False

    def test_a_timestamp_comparison_against_a_non_parameter_is_not_a_deadline(self):
        assert enforces_deadline(
            "function permit(uint256 d) external {\n"
            "    require(block.timestamp > lastPoke);\n}\n") is False

    def test_an_expiry_named_non_parameter_still_counts(self):
        # The fallback: a storage field named for expiry is the check even
        # though it is not in the parameter list.
        assert enforces_deadline(
            "function permit(bytes sig) external {\n"
            "    require(block.timestamp <= order.expiry);\n}\n") is True

    def test_a_check_in_a_sibling_function_does_not_count(self):
        src = ("function cancel(uint256 d) external {\n"
               "    require(d >= block.timestamp);\n}\n"
               "function permit(uint256 d) external { nonces[o]++; }\n")
        assert enforces_deadline(src) is False

    def test_no_permit_body_falls_back_to_the_whole_source(self):
        # A forwarding call site: the token owns the check, and the caller has
        # no body of its own to look inside.
        assert enforces_deadline(
            "token.permit(o, s, a, deadline, v, r, s);\n"
            "require(block.timestamp <= deadline);\n") is True

    def test_empty_input_is_false_not_an_error(self):
        assert enforces_deadline("") is False
        assert enforces_deadline(None) is False  # type: ignore[arg-type]
