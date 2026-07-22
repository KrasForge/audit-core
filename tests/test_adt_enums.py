"""ADT (StrEnum) migration of the high-traffic detector cores (#2044).

Verifies the fields are now real enums, that they compare/serialise identically
to the strings they replaced (no artifact drift), and that the case set is
enumerable for readers and reviewers.
"""

from __future__ import annotations

import json

from audit_core.phases.p3_automated_triage.reentrancy_pass import (
    ReentrancyFinding,
    ReentrancyKind,
)
from audit_core.phases.p3_automated_triage.rounding_scan import (
    Credits,
    Direction,
    Op,
    RoundingSite,
    classify_function,
    find_rounding_sites,
)


class TestRoundingEnums:
    def test_op_direction_are_enums(self):
        sites = find_rounding_sites("function f() public { x = a / b; }", "F.sol")
        assert sites
        assert isinstance(sites[0].op, Op)
        assert isinstance(sites[0].direction, Direction)

    def test_strenum_equals_and_serialises_as_value(self):
        # A StrEnum member is a str and equals / serialises as its value, so the
        # on-disk JSON is byte-identical to the pre-migration string field.
        assert Op.DIV == "div"
        assert Direction.FLOOR == "floor"
        assert json.dumps(Op.DIV) == '"div"'

    def test_to_dict_json_round_trips_to_plain_strings(self):
        site = RoundingSite(file="F.sol", line=1, op=Op.DIV,
                            direction=Direction.FLOOR, expression="a / b")
        reloaded = json.loads(json.dumps(site.to_dict()))
        assert reloaded["op"] == "div"
        assert reloaded["direction"] == "floor"

    def test_classify_function_returns_credits_enum(self):
        result = classify_function("withdrawFee")
        assert isinstance(result, Credits)
        assert result == "protocol"

    def test_case_set_is_enumerable(self):
        assert {m.value for m in Op} == {"div", "round-call", "convert"}
        assert {m.value for m in Direction} == {"floor", "ceil", "unknown"}
        assert {m.value for m in Credits} == {"caller", "protocol", "unknown"}


class TestReentrancyKind:
    def test_kind_is_enum(self):
        finding = ReentrancyFinding(
            kind=ReentrancyKind.READ_ONLY, file="F.sol", line=1,
            function="get", state_var="x", sibling="poke", detail="…",
        )
        assert isinstance(finding.kind, ReentrancyKind)

    def test_serialises_identically(self):
        finding = ReentrancyFinding(
            kind=ReentrancyKind.CROSS_FUNCTION, file="F.sol", line=1,
            function="a", state_var="x", sibling="b", detail="…",
        )
        assert json.loads(json.dumps(finding.to_dict()))["kind"] == "cross-function"

    def test_set_membership_matches_strings(self):
        # Enum members share str's hash, so set-based tests keep working.
        kinds = {ReentrancyKind.READ_ONLY, ReentrancyKind.CROSS_FUNCTION}
        assert "read-only" in kinds
        assert kinds == {"read-only", "cross-function"}
