"""Tests for the class-36 ``process-defect`` emitter (process-defect-scan)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.models import DocumentationReadiness, ReadinessItem
from audit_core.phases.p0_scoping.intake_readiness import compute_readiness
from audit_core.phases.p3_automated_triage.process_defect_scan import (
    BUG_CLASS,
    conformance_findings,
    construct_findings,
    natspec_findings,
    readiness_findings,
    scan_findings,
)

# ── source fixtures ─────────────────────────────────────────────────────────

# An undocumented public function and an undocumented event → both 36.6.
UNDOCUMENTED = """
pragma solidity 0.8.20;
contract A {
    event Transfer(address from, address to, uint256 amount);
    function deposit(uint256 amount) external {
        balances[msg.sender] += amount;
    }
}
"""

# A fully NatSpec'd public function and event → 36.6 stays quiet.
DOCUMENTED = """
pragma solidity 0.8.20;
contract B {
    /// @notice Emitted on every deposit.
    event Transfer(address from, address to, uint256 amount);

    /// @notice Deposit `amount` tokens.
    /// @param amount the amount deposited
    function deposit(uint256 amount) external {
        balances[msg.sender] += amount;
    }
}
"""

# An internal function is not a public interface → no 36.6.
INTERNAL_ONLY = """
pragma solidity 0.8.20;
contract C {
    function _credit(uint256 amount) internal {
        balances[msg.sender] += amount;
    }
}
"""

# Undocumented assembly use → 36.5.
DANGEROUS_UNDOC = """
pragma solidity 0.8.20;
contract D {
    /// @notice public entry
    function ptr() external returns (uint256 x) {
        assembly { x := mload(0x40) }
    }
}
"""

# Documented dangerous construct → 36.5 quiet.
DANGEROUS_DOC = """
pragma solidity 0.8.20;
contract E {
    /// @notice public entry
    /// @dev uses inline assembly to read the free-memory pointer, bounded and safe
    function ptr() external returns (uint256 x) {
        assembly { x := mload(0x40) }
    }
}
"""


def _detectors(findings) -> set[str]:
    return {f.detector for f in findings}


# ── 36.6 NatSpec coverage ───────────────────────────────────────────────────

def test_natspec_flags_undocumented_public_function_and_event():
    dets = _detectors(natspec_findings([("A.sol", UNDOCUMENTED)]))
    assert dets == {f"{BUG_CLASS}-36.6"}
    findings = natspec_findings([("A.sol", UNDOCUMENTED)])
    # both the function and the event are flagged
    assert len(findings) == 2


def test_natspec_quiet_on_fully_documented():
    assert natspec_findings([("B.sol", DOCUMENTED)]) == []


def test_natspec_ignores_internal_functions():
    assert natspec_findings([("C.sol", INTERNAL_ONLY)]) == []


# ── 36.5 undocumented dangerous constructs ──────────────────────────────────

def test_construct_flags_undocumented_assembly():
    findings = construct_findings([("D.sol", DANGEROUS_UNDOC)])
    assert _detectors(findings) == {f"{BUG_CLASS}-36.5"}
    assert findings[0].severity == "low"


def test_construct_quiet_when_documented():
    assert construct_findings([("E.sol", DANGEROUS_DOC)]) == []


# ── 36.1 / 36.2 / 36.3 intake gate ──────────────────────────────────────────

def test_readiness_findings_emit_missing_artifacts():
    readiness = DocumentationReadiness(items=[
        ReadinessItem(item="spec/whitepaper", passed=False),
        ReadinessItem(item="architecture diagram", passed=False),
        ReadinessItem(item="threat model", passed=False),
        ReadinessItem(item="runnable tests", passed=True),
    ])
    dets = _detectors(readiness_findings(readiness))
    assert dets == {
        f"{BUG_CLASS}-36.1", f"{BUG_CLASS}-36.2", f"{BUG_CLASS}-36.3",
    }
    # every emitted finding is certification/informational severity
    assert all(f.severity == "informational"
               for f in readiness_findings(readiness))


def test_readiness_findings_quiet_when_present():
    readiness = DocumentationReadiness(items=[
        ReadinessItem(item="spec/whitepaper", passed=True),
        ReadinessItem(item="architecture diagram", passed=True),
        ReadinessItem(item="threat model", passed=True),
    ])
    assert readiness_findings(readiness) == []


def test_readiness_findings_accept_dict_form():
    readiness = {"items": [{"item": "threat model", "passed": False}]}
    assert _detectors(readiness_findings(readiness)) == {f"{BUG_CLASS}-36.3"}


def test_intake_gate_emits_missing_threat_model(tmp_path: Path):
    # A bare repo has no threat-model doc; the process-defect emitter turns the
    # gate's missing-artifact flag into an explicit 36.3 finding.
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "A.sol").write_text("contract A {}")
    scope = {"target": {"commit": "a" * 40}, "inScope": ["src/A.sol"]}
    dr = compute_readiness(tmp_path, scope, terms=None)
    assert f"{BUG_CLASS}-36.3" in _detectors(readiness_findings(dr))


def test_intake_gate_detects_present_threat_model(tmp_path: Path):
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "threat-model.md").write_text("# Threat Model\nSTRIDE")
    scope = {"target": {"commit": "a" * 40}, "inScope": []}
    dr = compute_readiness(tmp_path, scope, terms=None)
    tm = next(i for i in dr.items if i.item == "threat model")
    assert tm.passed is True


# ── 36.4 spec-conformance drift ─────────────────────────────────────────────

def test_conformance_maps_drift_to_36_4():
    blr = {"items": [
        {"category": "spec-drift", "status": "drift",
         "spec": "Only the admin can upgrade"},
        {"category": "flow-conformance", "status": "enforced", "spec": "deposit"},
    ]}
    findings = conformance_findings(blr)
    assert _detectors(findings) == {f"{BUG_CLASS}-36.4"}
    assert findings[0].severity == "low"


def test_conformance_quiet_without_drift():
    blr = {"items": [
        {"category": "flow-conformance", "status": "enforced", "spec": "deposit"},
    ]}
    assert conformance_findings(blr) == []


# ── aggregation + CLI wiring ────────────────────────────────────────────────

def test_scan_findings_aggregates_source_rows():
    dets = _detectors(scan_findings([("A.sol", UNDOCUMENTED),
                                     ("D.sol", DANGEROUS_UNDOC)]))
    assert dets == {f"{BUG_CLASS}-36.6", f"{BUG_CLASS}-36.5"}


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "A.sol").write_text(UNDOCUMENTED)
    out = tmp_path / "out"
    # Seed a Phase 0 intake artifact so 36.1–36.3 also emit through the CLI.
    (out / "p0_scoping").mkdir(parents=True)
    (out / "p0_scoping" / "intake.json").write_text(json.dumps({
        "documentationReadiness": {
            "items": [{"item": "threat model", "passed": False}],
        },
    }))
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "process-defect-scan", str(repo),
         "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "process-defect-scan")
    dets = {f["detector"] for f in run["findings"]}
    assert f"{BUG_CLASS}-36.6" in dets
    assert f"{BUG_CLASS}-36.3" in dets


# ── regression: blank line detaches the NatSpec block (#1858) ────────────────

# A NatSpec block separated from the declaration by a blank line must NOT count
# as present — the blank line breaks the block. (The old ``.rstrip()`` swallowed
# the blank line, so the guard was unreachable and 36.6 was suppressed.)
BLANK_LINE_NATSPEC = """
pragma solidity 0.8.20;
contract A {
    /// @notice Deposit tokens.

    function deposit(uint256 amount) external {
        x += amount;
    }
}
"""


def test_natspec_blank_line_detaches_block():
    findings = natspec_findings([("A.sol", BLANK_LINE_NATSPEC)])
    assert _detectors(findings) == {f"{BUG_CLASS}-36.6"}
    assert "deposit" in findings[0].description


# ── regression: comment / string stripping (#1858) ───────────────────────────

# A ``function`` keyword inside a comment is not a real declaration — no phantom
# 36.6. The real ``clear`` carries a NatSpec, so the file is clean.
PHANTOM_IN_COMMENT = """
pragma solidity 0.8.20;
contract A {
    uint256 n;
    // helper note: unlike function reset() the public path keeps history
    /// @notice Clear the counter.
    function clear() external {
        n = 0;
    }
}
"""


def test_natspec_ignores_function_keyword_in_comment():
    findings = natspec_findings([("A.sol", PHANTOM_IN_COMMENT)])
    assert findings == []
    # the phantom `function reset()` inside the comment is never flagged
    assert not any("reset" in f.description for f in findings)


# A dangerous token inside a body comment is not a real use — no phantom 36.5.
COMMENT_DELEGATECALL = """
pragma solidity 0.8.20;
contract B {
    /// @notice safe transfer
    function pay(address to) external {
        // we deliberately avoid .delegatecall() here for safety
        payable(to).transfer(1);
    }
}
"""


def test_construct_ignores_dangerous_token_in_comment():
    assert construct_findings([("B.sol", COMMENT_DELEGATECALL)]) == []


# A ``}`` inside a string literal must not truncate the brace-matched body, or a
# dangerous construct after the string is missed.
STRING_BRACE_BODY = """
pragma solidity 0.8.20;
contract C {
    /// @notice does a thing
    function f() external returns (uint256 x) {
        string memory s = "oops }";
        assembly { x := mload(0x40) }
    }
}
"""


def test_construct_string_brace_does_not_truncate_body():
    findings = construct_findings([("C.sol", STRING_BRACE_BODY)])
    assert _detectors(findings) == {f"{BUG_CLASS}-36.5"}
    assert "inline assembly" in findings[0].description


# ── regression: construct-adjacent documentation only (#1858) ────────────────

# A @custom note that is not adjacent to the assembly block no longer documents
# it — the assembly is still flagged even though the (unrelated) delegatecall
# annotation lives in the same function body.
UNRELATED_NOTE = """
pragma solidity 0.8.20;
contract G {
    /// @notice upgradeable proxy
    function exec(address impl, bytes calldata data) external {
        // @custom:oz-upgrades-unsafe-allow delegatecall
        (bool ok, ) = impl.delegatecall(data);
        assembly { sstore(0, ok) }
    }
}
"""


def test_construct_unrelated_note_does_not_document_other_construct():
    findings = construct_findings([("G.sol", UNRELATED_NOTE)])
    assert _detectors(findings) == {f"{BUG_CLASS}-36.5"}
    assert "inline assembly" in findings[0].description
    assert "exec" in findings[0].description


# A @dev note in the comment line directly above a construct still documents it.
ADJACENT_NOTE = """
pragma solidity 0.8.20;
contract H {
    /// @notice proxy exec
    function exec(address impl, bytes calldata data) external {
        // @dev delegatecall into a trusted, immutable implementation
        (bool ok, ) = impl.delegatecall(data);
    }
}
"""


def test_construct_adjacent_note_documents():
    assert construct_findings([("H.sol", ADJACENT_NOTE)]) == []


# ── regression: the ``*/`` walk stops at a blank / non-comment line (#2597) ───

# ``deposit`` carries no NatSpec, but the trailing ``/* running total */`` on the
# state-variable line above it ends in ``*/``, so the upward walk kept going —
# past a blank line and past `view1`'s whole declaration — until it reached the
# earlier ``/**`` block, which then counted as `deposit`'s NatSpec.
STRAY_BLOCK_CLOSE_NATSPEC = """
pragma solidity 0.8.20;
contract A {
    /** @notice Documented getter. */
    function view1() external view returns (uint256) { return 1; }

    uint256 public total; /* running total */
    function deposit(uint256 amount) external {
        total += amount;
    }
}
"""


def test_natspec_stray_block_close_does_not_borrow_earlier_doc():
    # A trailing ``/* … */`` on the line above a declaration let the ``*/``
    # branch of the NatSpec walk absorb arbitrary preceding source up to an
    # earlier ``/**`` opener, so an undocumented public function read as
    # documented and 36.6 was silently suppressed. (#2597)
    findings = natspec_findings([("A.sol", STRAY_BLOCK_CLOSE_NATSPEC)])
    assert _detectors(findings) == {f"{BUG_CLASS}-36.6"}
    assert "deposit" in findings[0].description


# The @dev note documents `safe`, not `exec`; the ``/* pad */`` line above `exec`
# must not let the walk reach it and mark the delegatecall as documented.
STRAY_BLOCK_CLOSE_CONSTRUCT = """
pragma solidity 0.8.20;
contract B {
    /**
     * @dev documents this function's own special code use.
     */
    function safe() external {}

    uint256 x; /* pad */
    function exec(address impl, bytes calldata data) external {
        (bool ok, ) = impl.delegatecall(data);
    }
}
"""


def test_construct_stray_block_close_does_not_borrow_earlier_doc():
    # The same unbounded ``*/`` walk pulled another function's @dev note in as
    # this function's NatSpec, so an undocumented delegatecall was treated as a
    # documented special code use and 36.5 never fired. (#2597)
    findings = construct_findings([("B.sol", STRAY_BLOCK_CLOSE_CONSTRUCT)])
    assert _detectors(findings) == {f"{BUG_CLASS}-36.5"}
    assert "exec" in findings[0].description
    assert "delegatecall" in findings[0].description


# A real multi-line ``/** … */`` block directly above the declaration, and a
# real one-line ``/** … */`` — both must still count after the walk was bounded.
BLOCK_NATSPEC_FORMS = """
pragma solidity 0.8.20;
contract C {
    /**
     * @notice Deposit tokens.
     * @param amount how much
     */
    function deposit(uint256 amount) external { total += amount; }

    /** @notice Read the total. */
    function total_() external view returns (uint256) { return total; }
}
"""


def test_natspec_block_forms_still_count():
    # Guard the fix against over-correcting: bounding the ``*/`` walk must not
    # stop a genuine multi-line or one-line ``/** … */`` block directly above a
    # declaration from counting as NatSpec. (#2597)
    assert natspec_findings([("C.sol", BLOCK_NATSPEC_FORMS)]) == []


# A plain ``/* … */`` block carrying no NatSpec tag is not documentation.
PLAIN_BLOCK_COMMENT = """
pragma solidity 0.8.20;
contract D {
    /* bookkeeping */
    function deposit(uint256 amount) external { total += amount; }
}
"""


def test_natspec_plain_block_comment_is_not_natspec():
    # A one-line ``/* … */`` with no NatSpec tag documents nothing; it must not
    # short-circuit the walk into reporting a block. (#2597)
    findings = natspec_findings([("D.sol", PLAIN_BLOCK_COMMENT)])
    assert _detectors(findings) == {f"{BUG_CLASS}-36.6"}
    assert "deposit" in findings[0].description


# ── #3290: engagement-level rows still need a schema-valid location ─────────


class TestEngagementRowsCarryProvenance:
    """Rows 36.1-36.4 have no source line, and shipping ``file=""``/``line=0`` made
    every one of them a schema error — `audit-core validate` reported 22 errors and
    199 warnings, all from these rows. They now point at the artefact that evidences
    the claim, which is both valid and the location a reader wants."""

    def test_readiness_rows_point_at_the_intake_artefact(self):
        from audit_core.phases.p3_automated_triage.process_defect_scan import (
            readiness_findings,
        )

        out = readiness_findings({"items": [
            {"item": "spec/whitepaper", "passed": False},
        ]})
        assert out, "an unmet readiness item must still be reported"
        for f in out:
            assert f.file, "file must not be empty (schema)"
            assert f.line >= 1, "line must be >= 1 (schema)"
            assert "intake" in f.file

    def test_every_emitted_finding_is_schema_locatable(self):
        from audit_core.phases.p3_automated_triage.process_defect_scan import (
            conformance_findings,
            readiness_findings,
        )

        out = readiness_findings({"items": [
            {"item": "spec/whitepaper", "passed": False},
            {"item": "architecture diagram", "passed": False},
        ]})
        out += conformance_findings({"items": [
            {"category": "spec-drift", "status": "drift", "spec": "fees accrue daily"},
        ]})
        assert len(out) >= 3
        assert all(f.file and f.line >= 1 for f in out), [
            (f.detector, f.file, f.line) for f in out
        ]
