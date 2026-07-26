"""Tests for the codeless-call-target ("phantom function") detector (#3.1.57).

Positives cover a checked low-level call whose target is a parameter (an encoded
``transferFrom``) and one whose target is a state variable (a ``bytes`` payload).
Negatives cover every safe idiom the pass must stay quiet on: an ``immutable``
target, an inline ``code.length`` guard, an ``isContract`` guard, an OpenZeppelin
``Address.functionCall``, a bare ``call{value:}("")`` ETH send (empty calldata,
legitimately targets EOAs), an *unchecked* call (``lowlevel_scan``'s domain),
``address(this)``, and a locally ``new``-constructed target.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.codeless_call_scan import (
    find_codeless_call_issues,
    fold_into_static_analysis,
    scan_findings,
)

# ── positives ──────────────────────────────────────────────────────────────

PARAM_TARGET = """
contract Router {
    mapping(address => uint256) public deposited;
    function pull(address token, address from, uint256 amt) external {
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(0x23b872dd, from, address(this), amt));
        require(ok, "transfer failed");
        deposited[from] += amt;
    }
}
"""

STATE_TARGET = """
contract Settlement {
    address settler;
    function settle(bytes calldata data) external {
        (bool ok, ) = settler.call(data);
        require(ok, "settle failed");
    }
}
"""

# ── negatives ──────────────────────────────────────────────────────────────

IMMUTABLE_TARGET = """
contract Router {
    address immutable token;
    function pull(address from, uint256 amt) external {
        (bool ok, ) = token.call(abi.encodeWithSelector(0x23b872dd, from, address(this), amt));
        require(ok);
    }
}
"""

CODE_LENGTH_GUARD = """
contract Router {
    function pull(address token, uint256 amt) external {
        require(token.code.length > 0, "no code");
        (bool ok, ) = token.call(abi.encodeWithSelector(0xa9059cbb, msg.sender, amt));
        require(ok);
    }
}
"""

IS_CONTRACT_GUARD = """
contract Router {
    function pull(address token, uint256 amt) external {
        require(isContract(token), "eoa");
        (bool ok, ) = token.call(abi.encodeWithSelector(0xa9059cbb, msg.sender, amt));
        require(ok);
    }
    function isContract(address a) internal view returns (bool) { return a.code.length > 0; }
}
"""

ADDRESS_HELPER = """
contract Router {
    using Address for address;
    function pull(address token, uint256 amt) external {
        bytes memory ret = Address.functionCall(token, abi.encodeWithSelector(0xa9059cbb, msg.sender, amt));
        ret;
    }
}
"""

ETH_SEND_EMPTY = """
contract Payer {
    function pay(address to, uint256 amt) external {
        (bool ok, ) = to.call{value: amt}("");
        require(ok, "eth send failed");
    }
}
"""

UNCHECKED_CALL = """
contract Poker {
    address settler;
    function poke(bytes calldata data) external {
        settler.call(data);
    }
}
"""

THIS_TARGET = """
contract Multi {
    function multi(bytes calldata data) external {
        (bool ok, ) = address(this).call(data);
        require(ok);
    }
}
"""

NEW_TARGET = """
contract Factory {
    function deploy(bytes calldata data) external {
        Widget w = new Widget();
        (bool ok, ) = w.call(data);
        require(ok);
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_codeless_call_issues([("T.sol", src)])}


class TestPositives:
    def test_param_target_flagged(self):
        assert _shapes(PARAM_TARGET) == {"unchecked-call-target-existence"}

    def test_state_target_flagged(self):
        assert _shapes(STATE_TARGET) == {"unchecked-call-target-existence"}

    def test_rationale_names_the_target(self):
        issue = find_codeless_call_issues([("T.sol", PARAM_TARGET)])[0]
        assert "token" in issue.rationale


class TestNegatives:
    def test_safe_idioms_are_silent(self):
        for label, src in [
            ("immutable-target", IMMUTABLE_TARGET),
            ("code-length-guard", CODE_LENGTH_GUARD),
            ("is-contract-guard", IS_CONTRACT_GUARD),
            ("address-helper", ADDRESS_HELPER),
            ("eth-send-empty", ETH_SEND_EMPTY),
            ("unchecked-call", UNCHECKED_CALL),
            ("this-target", THIS_TARGET),
            ("new-target", NEW_TARGET),
        ]:
            assert find_codeless_call_issues([(f"{label}.sol", src)]) == [], label


class TestFindingMetadata:
    def test_severity_confidence_tag_line(self):
        f = next(
            f for f in scan_findings([("m.sol", PARAM_TARGET)])
            if f.detector == "unchecked-call-target-existence")
        assert f.severity == "medium"
        assert f.confidence == "low"
        assert f.description.startswith("[codeless-call]")
        assert f.line > 0

    def test_issue_to_dict_shape(self):
        issue = find_codeless_call_issues([("T.sol", STATE_TARGET)])[0]
        assert set(issue.to_dict()) == {
            "shape", "file", "line", "snippet", "rationale"}


class TestFold:
    def test_fold_appends_a_run(self):
        data = fold_into_static_analysis(
            None, scan_findings([("m.sol", PARAM_TARGET)]))
        run = next(r for r in data["runs"] if r["tool"] == "codeless-call-scan")
        assert run["findings"]


# -- scan_repo wiring (#2583) ------------------------------------------------
# The `scan_repo` shell — the entire CLI/MCP entry path for this detector — had
# every body statement missed by the full suite, so a regression in how the repo
# is read (a changed gather_sources signature, a lost in-scope filter) would have
# reached a real audit with the detector silently finding nothing. "Empty" would
# have read as "clean". (#2583)


def test_scan_repo_reads_repo_sources(tmp_path):
    from audit_core.phases.p3_automated_triage.codeless_call_scan import scan_repo

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Sample.sol").write_text(PARAM_TARGET)
    findings = scan_repo(tmp_path)
    assert findings, "scan_repo found nothing in a repo the pure core flags"
    assert {f.detector for f in findings} == {
        f.detector for f in scan_findings([("src/Sample.sol", PARAM_TARGET)])
    }


def test_scan_repo_on_an_empty_repo_is_quiet(tmp_path):
    from audit_core.phases.p3_automated_triage.codeless_call_scan import scan_repo

    (tmp_path / "src").mkdir()
    assert scan_repo(tmp_path) == []


def test_scan_repo_folds_into_static_analysis(tmp_path):
    from audit_core.phases.p3_automated_triage.codeless_call_scan import scan_repo

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Sample.sol").write_text(PARAM_TARGET)
    data = fold_into_static_analysis(None, scan_repo(tmp_path))
    assert data["runs"], "the scan_repo path must reach static-analysis.json"
    assert data["runs"][-1]["findings"]
