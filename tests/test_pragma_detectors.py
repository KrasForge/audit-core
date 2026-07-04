"""Golden fixtures for the compiler / pragma detectors (#431)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.pragma_scan import find_pragma_issues


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_pragma_issues([("C.sol", src)])}


def test_caret_pragma_floating():
    assert _shapes("pragma solidity ^0.8.19;") == {"floating-pragma"}


def test_locked_pragma_quiet():
    assert _shapes("pragma solidity 0.8.19;") == set()


def test_outdated_locked_pragma():
    assert _shapes("pragma solidity 0.7.6;") == {"outdated-pragma"}


def test_floating_and_outdated_pragma():
    assert _shapes("pragma solidity ^0.7.6;") == {"floating-pragma", "outdated-pragma"}


def test_bounded_range_quiet():
    assert _shapes("pragma solidity >=0.8.0 <0.9.0;") == set()


def test_unbounded_ge_floating():
    assert _shapes("pragma solidity >=0.8.0;") == {"floating-pragma"}


def test_line_reported():
    src = "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.0;\ncontract C {}"
    issue = find_pragma_issues([("C.sol", src)])[0]
    assert issue.line == 2
