"""An enum is not a state machine, and a comment is not a contract (#3279 f/u).

On a Compound V2 fork this pass reported 55 machines and 318 `unused-state`
risks for a codebase with no state-machine pattern at all: the "state variables"
were `Error err; MathError mathErr;` — Compound's error-code enums, declared bare
inside functions and inside its `*LocalVars` structs.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.phases.p2_threat_modeling.state_machine_analysis import (
    run_state_machine_analysis,
)

_REAL = """
pragma solidity ^0.8.0;

/// @param seizerToken The contract seizing the collateral (i.e. borrowed cToken)
contract Escrow {
    enum Status { Created, Funded, Released }
    Status public status;

    struct LocalVars { Status tmp; }

    function fund() external {
        Status s;
        require(status == Status.Created, "bad state");
        status = Status.Funded;
    }
    function release() external { status = Status.Released; }
}
"""

_ERROR_CODE_ENUM_ONLY = """
pragma solidity 0.6.12;
contract CToken {
    enum MathError { NO_ERROR, DIVISION_BY_ZERO, INTEGER_OVERFLOW }
    enum Error { NO_ERROR, UNAUTHORIZED, COMPTROLLER_REJECTION }

    struct MintLocalVars { Error err; MathError mathErr; uint x; }

    function mintFresh() internal returns (uint) {
        MathError mathErr;
        Error err;
        return uint(err);
    }
}
"""


def _run(tmp_path: Path, source: str, name: str = "A.sol") -> dict:
    (tmp_path / "src").mkdir(parents=True, exist_ok=True)
    (tmp_path / "src" / name).write_text(source)
    r = run_state_machine_analysis(tmp_path)
    return r.to_dict() if hasattr(r, "to_dict") else r


def test_error_code_enums_are_not_state_machines(tmp_path):
    """Bare locals and struct fields must not become state variables."""
    d = _run(tmp_path, _ERROR_CODE_ENUM_ONLY)
    assert d["machines"] == [], (
        f"phantom machines: {[m['enumName'] for m in d['machines']]}"
    )
    assert d["risks"] == [], f"{len(d['risks'])} false risks"


def test_a_real_state_machine_is_still_detected(tmp_path):
    d = _run(tmp_path, _REAL)
    assert len(d["machines"]) == 1
    m = d["machines"][0]
    assert m["enumName"] == "Status"
    assert m["stateVariable"] == "status"
    assert len(m["transitions"]) == 2, "transitions must still be extracted"


def test_a_natspec_mention_is_not_the_enclosing_contract(tmp_path):
    """`_RE_CONTRACT` matched "The contract seizing the collateral" and
    attributed following declarations to a contract named `seizing`."""
    d = _run(tmp_path, _REAL)
    assert d["machines"][0]["contract"] == "Escrow"


def test_struct_field_alone_yields_no_machine(tmp_path):
    d = _run(tmp_path, """
pragma solidity ^0.8.0;
contract C {
    enum Kind { A, B }
    struct Config { Kind priceSource; }
    function f(Config memory c) external pure returns (uint) { return uint(c.priceSource); }
}
""")
    assert d["machines"] == []
