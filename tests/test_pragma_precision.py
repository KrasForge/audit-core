"""Precision of the AST/IR-lexed pragma pass — no comment/string false positives (#2056).

The pass now scans the kernel/frontend-lexed source (comments and string
literals blanked, byte offsets preserved) instead of raw text, so a pragma that
only appears inside a comment or a string is not reported, while real pragmas
still flag at the correct line.
"""

from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from audit_core.phases.p3_automated_triage.pragma_scan import find_pragma_issues


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_pragma_issues([("C.sol", src)])}


class TestNoFalsePositives:
    def test_commented_out_pragma_is_ignored(self):
        assert _shapes("// pragma solidity ^0.8.0;\ncontract C {}") == set()

    def test_block_commented_pragma_is_ignored(self):
        assert _shapes("/* pragma solidity ^0.7.0; */\ncontract C {}") == set()

    def test_pragma_in_string_is_ignored(self):
        src = 'contract C { string s = "pragma solidity ^0.8.0;"; }'
        assert _shapes(src) == set()


class TestStillDetectsRealPragmas:
    def test_floating_still_flagged(self):
        assert _shapes("pragma solidity ^0.8.19;") == {"floating-pragma"}

    def test_outdated_still_flagged(self):
        assert _shapes("pragma solidity ^0.7.6;") == {"floating-pragma", "outdated-pragma"}

    def test_line_number_preserved(self):
        src = "// header\npragma solidity ^0.8.0;\ncontract C {}"
        issue = find_pragma_issues([("C.sol", src)])[0]
        assert issue.line == 2


class TestMetamorphic:
    @given(st.sampled_from(["^0.8.19", ">=0.8.0", "^0.7.6"]))
    def test_commenting_out_a_pragma_removes_the_finding(self, constraint):
        live = f"pragma solidity {constraint};"
        commented = f"// pragma solidity {constraint};"
        assert find_pragma_issues([("C.sol", live)])  # real pragma flags
        assert not find_pragma_issues([("C.sol", commented)])  # commented does not
