"""Golden fixtures for the denial-of-service / griefing detector (dos_scan).

Two shapes: ``unbounded-loop`` (a loop bound by a user-growable state array's
``.length`` — iteration cost climbs until the flow is gas-bricked) and
``call-in-loop`` (an external transfer / low-level call inside a loop body — one
reverting or gas-heavy recipient bricks the whole batch, a push-payment DoS).

These fixtures pin the fix from issue #1873: the pass strips comments / string
literals before matching, so a ``for`` / ``while`` / ``.transfer(`` / a
``Type[] name;`` state-array declaration that lives only inside a comment or a
string literal can neither fabricate a finding nor let a string brace desync the
loop-body brace matcher. They also guard the pre-existing behaviour that must
survive the strip: the cached-length handling (#1065), the ``memory`` /
``calldata`` local-array exclusion, and the finding metadata / fold shape.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.dos_scan import (
    find_dos_issues,
    fold_into_static_analysis,
    scan_findings,
)


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_dos_issues([("D.sol", src)])}


# ── positive controls: genuine live code must still fire ─────────────────────

# A loop bound by a state array's .length that any caller can grow.
UNBOUNDED_LOOP = """
contract C {
    address[] holders;
    uint256 total;
    function pay() external {
        for (uint256 i; i < holders.length; i++) {
            total += 1;
        }
    }
}
"""

# An external transfer inside a loop -> push-payment DoS (also unbounded).
CALL_IN_LOOP = """
contract C {
    address[] holders;
    function pay() external {
        for (uint256 i; i < holders.length; i++) {
            payable(holders[i]).transfer(1);
        }
    }
}
"""

# The loop is bound by a local that cached a *state* array's length (#1065):
# `uint len = arr.length; for(; i < len;)` hides the array from the header.
CACHED_LENGTH_LOOP = """
contract C {
    address[] holders;
    uint256 total;
    function pay() external {
        uint256 len = holders.length;
        for (uint256 i; i < len; i++) {
            total += 1;
        }
    }
}
"""

# A loop bound by a `memory` local array's length — not user-growable state, so
# it must stay quiet (guards the memory/calldata-location exclusion).
MEMORY_ARRAY_LOOP = """
contract C {
    uint256 total;
    function pay(uint256[] memory xs) external {
        for (uint256 i; i < xs.length; i++) {
            total += xs[i];
        }
    }
}
"""


def test_unbounded_loop_flagged():
    assert "unbounded-loop" in _shapes(UNBOUNDED_LOOP)


def test_call_in_loop_flagged():
    shapes = _shapes(CALL_IN_LOOP)
    assert "call-in-loop" in shapes
    assert "unbounded-loop" in shapes


def test_cached_length_loop_flagged():
    assert "unbounded-loop" in _shapes(CACHED_LENGTH_LOOP)


def test_memory_array_loop_quiet():
    assert "unbounded-loop" not in _shapes(MEMORY_ARRAY_LOOP)


# ── #1873: comment / string stripping ────────────────────────────────────────

# A commented `.transfer(1)` inside a real loop body: on raw text the comment's
# call token sits inside the loop span and wrongly emits `call-in-loop`.
# Stripping the comment blanks it and the pass stays quiet.
COMMENTED_TRANSFER_IN_LOOP = """
contract C {
    uint256 total;
    function batch(address[] calldata tos) external {
        for (uint256 i; i < tos.length; i++) {
            // beware: recipient.transfer(1) here would be a push-payment DoS
            total += 1;
        }
    }
}
"""

# An entire loop bound by a genuine state array lives only inside a comment.
# On raw text `_LOOP_RE` picks up the commented `for` and its `holders.length`
# header -> a fabricated `unbounded-loop`. Stripping removes it.
COMMENTED_OUT_LOOP = """
contract C {
    address[] holders;
    function f() external {
        // for (uint256 i; i < holders.length; i++) { holders[i] = msg.sender; }
        total += 1;
    }
}
"""

# A commented-out state-array declaration. On raw text `_STATE_ARRAY_RE` matches
# `address[] holders;` in the comment, so a genuine loop over a *memory* param
# `holders` is falsely treated as unbounded. Stripping keeps the memory loop
# quiet.
COMMENTED_STATE_ARRAY_DECL = """
contract C {
    uint256 total;
    // address[] holders;  legacy state, since removed
    function f(uint256[] memory holders) external {
        for (uint256 i; i < holders.length; i++) {
            total += holders[i];
        }
    }
}
"""

# A string literal carries a stray `{`. On raw text the loop-body brace matcher
# counts it, so the loop span runs past its real `}` and swallows the
# `.transfer(` that sits *after* the loop -> a false `call-in-loop`. Stripping
# the string blanks the brace and the span closes correctly.
STRING_BRACE_DESYNC = """
contract C {
    address[] holders;
    uint256 total;
    event Log(string s);
    function pay() external {
        for (uint256 i; i < holders.length; i++) {
            emit Log("stray { open brace in a string");
            total += 1;
        }
        payable(msg.sender).transfer(0);
    }
}
"""


def test_commented_transfer_in_loop_not_fabricated():
    assert "call-in-loop" not in _shapes(COMMENTED_TRANSFER_IN_LOOP)


def test_commented_out_loop_not_fabricated():
    assert "unbounded-loop" not in _shapes(COMMENTED_OUT_LOOP)


def test_commented_state_array_decl_not_fabricated():
    # The only state-array decl is in a comment; the live loop is over a memory
    # param, so nothing should fire.
    assert "unbounded-loop" not in _shapes(COMMENTED_STATE_ARRAY_DECL)


def test_string_brace_does_not_desync_loop_span():
    # The `.transfer(0)` sits after the loop; a `{` in a string must not extend
    # the loop-body span to swallow it into a call-in-loop.
    shapes = _shapes(STRING_BRACE_DESYNC)
    assert "call-in-loop" not in shapes
    # the genuine unbounded loop over `holders` still fires
    assert "unbounded-loop" in shapes


# ── static-analysis output ───────────────────────────────────────────────────


def test_finding_metadata_unbounded_loop():
    findings = [f for f in scan_findings([("t.sol", UNBOUNDED_LOOP)])
                if f.detector == "unbounded-loop"]
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == "high"
    assert f.confidence == "medium"
    assert f.description.startswith("[DASP-6 Denial of Service]")
    assert f.line > 0


def test_finding_metadata_call_in_loop():
    findings = [f for f in scan_findings([("t.sol", CALL_IN_LOOP)])
                if f.detector == "call-in-loop"]
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == "high"
    assert f.confidence == "medium"
    assert f.description.startswith("[DASP-6 Denial of Service]")
    assert f.line > 0


class TestFold:
    def test_fold_appends_a_run(self):
        findings = scan_findings([("t.sol", UNBOUNDED_LOOP)])
        data = fold_into_static_analysis(None, findings)
        run = next(r for r in data["runs"] if r["tool"] == "dos-scan")
        assert run["findings"]
        assert run["findings"][0]["detector"] == "unbounded-loop"

    def test_fold_preserves_existing_runs(self):
        base = fold_into_static_analysis(
            None, scan_findings([("t.sol", UNBOUNDED_LOOP)]))
        merged = fold_into_static_analysis(
            base, scan_findings([("u.sol", CALL_IN_LOOP)]))
        assert sum(1 for r in merged["runs"] if r["tool"] == "dos-scan") == 2
