"""Golden fixtures and wiring tests for the ERC-2771 erc2771-scan pass (2.11)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.phases.p3_automated_triage.erc2771_scan import find_erc2771_issues

# Bad: the same authorization path reads the meta-tx sender with _msgSender()
# but gates on a raw msg.sender equality — inconsistent identity.
BAD_MIXED_IDENTITY = """
contract Vault is ERC2771Context {
    address public owner;
    mapping(address => uint256) public balance;

    function withdraw(uint256 amount) external {
        require(msg.sender == owner, "not owner");
        balance[_msgSender()] -= amount;
        payable(_msgSender()).transfer(amount);
    }
}
"""

# Bad: the trusted forwarder is settable post-deploy.
BAD_MUTABLE_FORWARDER = """
contract Relayed is ERC2771Context {
    address public trustedForwarder;

    function setTrustedForwarder(address f) external {
        trustedForwarder = f;
    }

    function isTrustedForwarder(address f) public view returns (bool) {
        return f == trustedForwarder;
    }
}
"""

# Bad: a _msgSender() override slices the appended sender off calldata with no
# minimum-length guard.
BAD_NO_LENGTH_GUARD = """
contract MetaTx {
    function _msgSender() internal view returns (address sender) {
        assembly {
            sender := shr(96, calldataload(sub(calldatasize(), 20)))
        }
    }
}
"""

# Good: correct single-forwarder OpenZeppelin ERC2771Context usage — the
# forwarder is immutable (set only in the constructor), the override guards on
# msg.data.length >= 20, and authorization is consistently on _msgSender().
GOOD_OZ_CONTEXT = """
contract ERC2771Context {
    address private immutable _trustedForwarder;

    constructor(address trustedForwarder_) {
        _trustedForwarder = trustedForwarder_;
    }

    function isTrustedForwarder(address forwarder) public view returns (bool) {
        return forwarder == _trustedForwarder;
    }

    function _msgSender() internal view returns (address sender) {
        if (isTrustedForwarder(msg.sender) && msg.data.length >= 20) {
            assembly {
                sender := shr(96, calldataload(sub(calldatasize(), 20)))
            }
        } else {
            return msg.sender;
        }
    }

    function _msgData() internal view returns (bytes calldata) {
        if (isTrustedForwarder(msg.sender) && msg.data.length >= 20) {
            return msg.data[:msg.data.length - 20];
        } else {
            return msg.data;
        }
    }
}

contract Vault is ERC2771Context {
    address public owner;
    mapping(address => uint256) public balance;

    function withdraw(uint256 amount) external {
        require(_msgSender() == owner, "not owner");
        balance[_msgSender()] -= amount;
        payable(_msgSender()).transfer(amount);
    }
}
"""

# Not an ERC-2771 contract at all — must be ignored even though it uses
# msg.sender in an auth check.
NOT_2771 = """
contract Token {
    address public owner;
    function rescue() external {
        require(msg.sender == owner, "not owner");
    }
}
"""

# FP guard: a `forwarder = ...` sitting only in a line comment / block comment /
# string literal is NOT live code and must not fire erc2771-mutable-forwarder.
# The forwarder itself is immutable (set only in the constructor). (#1887)
COMMENTED_FORWARDER_ASSIGN = """
contract Relayed is ERC2771Context {
    address public immutable trustedForwarder;

    constructor(address f) {
        trustedForwarder = f;
    }

    function doThing() external {
        // forwarder = attacker; historical note, not a real setter
        /* also trustedForwarder = badGuy; in an old draft */
        require(true, "trustedForwarder = spoofed");
    }
}
"""

# FP guard: a `msg.sender ==` gate that lives only inside a comment must not,
# together with a real `_msgSender()`, fire erc2771-mixed-identity. (#1887)
COMMENTED_MSGSENDER_AUTH = """
contract Vault is ERC2771Context {
    address public owner;

    function withdraw() external {
        // was: require(msg.sender == owner) — now uses the meta-tx sender
        require(_msgSender() == owner, "not owner");
    }
}
"""

# Acceptable: an upgradeable contract has no constructor and sets the trusted
# forwarder in its initialiser — the effectively-immutable-after-init pattern,
# not a live post-deploy setter, so no erc2771-mutable-forwarder. (#1887)
INITIALIZER_FORWARDER_SET = """
contract Relayed is ERC2771Context {
    address public trustedForwarder;

    function initialize(address f) external initializer {
        trustedForwarder = f;
    }

    function isTrustedForwarder(address f) public view returns (bool) {
        return f == trustedForwarder;
    }
}
"""

# Still bad even with the initialiser carve-out: a plainly-named setter that is
# not an initialiser must still fire erc2771-mutable-forwarder. (#1887)
NON_INIT_SETTER = """
contract Relayed is ERC2771Context {
    address public trustedForwarder;

    function setForwarder(address f) external {
        trustedForwarder = f;
    }
}
"""

# False-negative regression: the initialiser carve-out must key on an actual
# one-time-init *modifier*, not the function name. A runtime forwarder setter
# whose name merely *starts with* an init word — `initForwarder`, `setupRelay`,
# `initiateSwap` — carries no `initializer` modifier, so it is a live
# post-deploy setter and must still fire erc2771-mutable-forwarder. The old
# `startswith`-on-name carve-out swallowed all three (regression).
INIT_PREFIX_SETTER = """
contract Relayed is ERC2771Context {
    address public trustedForwarder;

    function initForwarder(address f) external {
        trustedForwarder = f;
    }
}
"""

SETUP_PREFIX_SETTER = """
contract Relayed is ERC2771Context {
    address public trustedForwarder;

    function setupRelay(address f) external {
        trustedForwarder = f;
    }
}
"""

INITIATE_PREFIX_SETTER = """
contract Relayed is ERC2771Context {
    address public trustedForwarder;

    function initiateSwap(address f) external {
        trustedForwarder = f;
    }
}
"""

# False-negative regression: an `initialize` with NO `initializer` modifier is
# *unprotected* — anyone can call it (possibly repeatedly) to reset the
# forwarder — so it must fire even though its name is exactly an init name. The
# old carve-out suppressed it purely on the name.
UNPROTECTED_INITIALIZE_SETTER = """
contract Relayed is ERC2771Context {
    address public trustedForwarder;

    function initialize(address f) external {
        trustedForwarder = f;
    }
}
"""

# Acceptable: an OZ `reinitializer(N)` upgrade hook is a version-gated one-time
# initializer, not a free post-deploy setter — carve it out even though its name
# does not look like an initialiser. (Under the old name-only carve-out this
# legitimate case was wrongly flagged.)
REINITIALIZER_FORWARDER_SET = """
contract Relayed is ERC2771Context {
    address public trustedForwarder;

    function migrateV2(address f) public reinitializer(2) {
        trustedForwarder = f;
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_erc2771_issues([("C.sol", src)])}


def test_mixed_identity_flagged():
    assert "erc2771-mixed-identity" in _shapes(BAD_MIXED_IDENTITY)


def test_mutable_forwarder_flagged():
    assert "erc2771-mutable-forwarder" in _shapes(BAD_MUTABLE_FORWARDER)


def test_no_length_guard_flagged():
    assert "erc2771-msgsender-no-length-guard" in _shapes(BAD_NO_LENGTH_GUARD)


def test_immutable_forwarder_not_flagged():
    # The forwarder is set only in the constructor (immutable) — a constructor
    # is not a `function`, so no settable-forwarder finding.
    assert "erc2771-mutable-forwarder" not in _shapes(GOOD_OZ_CONTEXT)


def test_guarded_override_not_flagged():
    # The override guards the slice on msg.data.length >= 20.
    assert "erc2771-msgsender-no-length-guard" not in _shapes(GOOD_OZ_CONTEXT)


def test_good_oz_context_quiet():
    # Correct single-forwarder OZ usage raises nothing.
    assert _shapes(GOOD_OZ_CONTEXT) == set()


def test_istrustedforwarder_arg_not_mixed_identity():
    # `isTrustedForwarder(msg.sender)` passes msg.sender as an argument — that is
    # a legitimate gate, not a raw msg.sender authorization equality.
    assert "erc2771-mixed-identity" not in _shapes(GOOD_OZ_CONTEXT)


def test_non_2771_ignored():
    assert _shapes(NOT_2771) == set()


def test_commented_forwarder_assign_not_flagged():
    # A `forwarder = ...` living only in a comment or a string literal is not a
    # state write — strip_noncode must keep it from firing the High
    # erc2771-mutable-forwarder. (#1887)
    assert "erc2771-mutable-forwarder" not in _shapes(COMMENTED_FORWARDER_ASSIGN)
    # And the file raises nothing at all (the real forwarder is immutable).
    assert _shapes(COMMENTED_FORWARDER_ASSIGN) == set()


def test_commented_msgsender_auth_not_mixed_identity():
    # A `msg.sender ==` gate that survives only in a comment must not combine
    # with a real _msgSender() to fake an erc2771-mixed-identity finding. (#1887)
    assert "erc2771-mixed-identity" not in _shapes(COMMENTED_MSGSENDER_AUTH)


def test_initializer_forwarder_set_not_flagged():
    # Setting the forwarder in an upgradeable contract's initialiser is the
    # effectively-immutable-after-init pattern, not a live setter. (#1887)
    assert "erc2771-mutable-forwarder" not in _shapes(INITIALIZER_FORWARDER_SET)


def test_non_initializer_setter_still_flagged():
    # The initialiser carve-out must not suppress an ordinary post-deploy
    # setter — that remains the real erc2771-mutable-forwarder hazard. (#1887)
    assert "erc2771-mutable-forwarder" in _shapes(NON_INIT_SETTER)


def test_init_prefix_runtime_setter_flagged():
    # `initForwarder` merely starts with "init" and carries no `initializer`
    # modifier — it is a live setter, not an initialiser, and must still fire.
    assert "erc2771-mutable-forwarder" in _shapes(INIT_PREFIX_SETTER)


def test_setup_prefix_runtime_setter_flagged():
    # `setupRelay` starts with "setup" but is not an initialiser.
    assert "erc2771-mutable-forwarder" in _shapes(SETUP_PREFIX_SETTER)


def test_initiate_prefix_runtime_setter_flagged():
    # `initiateSwap` starts with "init" but is not an initialiser.
    assert "erc2771-mutable-forwarder" in _shapes(INITIATE_PREFIX_SETTER)


def test_unprotected_initialize_setter_still_flagged():
    # An `initialize` with no `initializer` modifier is unprotected — the carve-
    # out keys on the modifier, not the name, so this live setter still fires.
    assert "erc2771-mutable-forwarder" in _shapes(UNPROTECTED_INITIALIZE_SETTER)


def test_reinitializer_forwarder_set_not_flagged():
    # A `reinitializer(N)` upgrade hook is a genuine (version-gated) one-time
    # initializer and must be carved out even though its name is not init-like.
    assert "erc2771-mutable-forwarder" not in _shapes(REINITIALIZER_FORWARDER_SET)


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Vault.sol").write_text(BAD_MIXED_IDENTITY)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    from audit_core.cli import main

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "erc2771-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "erc2771-scan")
    assert any(f["detector"] == "erc2771-mixed-identity" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import erc2771_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(erc2771_scan(str(repo), str(out)))
    assert any(r["tool"] == "erc2771-scan" for r in payload["runs"])
