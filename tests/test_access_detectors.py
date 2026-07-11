"""Tests for the access-control detectors (#328)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.access_scan import find_access_issues


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_access_issues([("A.sol", src)])}


class TestInitializer:
    def test_unprotected_initializer_flags(self):
        src = """
        contract C {
            function initialize(address _owner) external { owner = _owner; }
        }
        """
        assert "unprotected-initializer" in _shapes(src)

    def test_initializer_modifier_is_quiet(self):
        src = """
        contract C {
            function initialize(address _owner) external initializer { owner = _owner; }
        }
        """
        assert "unprotected-initializer" not in _shapes(src)


class TestTxOrigin:
    def test_tx_origin_auth_flags(self):
        src = """
        contract C {
            function withdraw() external { require(tx.origin == owner); pay(); }
        }
        """
        assert "tx-origin-auth" in _shapes(src)

    def test_msg_sender_is_quiet(self):
        src = """
        contract C {
            function withdraw() external { require(msg.sender == owner); pay(); }
        }
        """
        assert "tx-origin-auth" not in _shapes(src)


class TestPrivilegedSetter:
    def test_unguarded_setter_flags(self):
        src = """
        contract C {
            address owner;
            function setOwner(address o) external { owner = o; }
        }
        """
        assert "unprotected-setter" in _shapes(src)

    def test_only_owner_is_quiet(self):
        src = """
        contract C {
            address owner;
            function setOwner(address o) external onlyOwner { owner = o; }
        }
        """
        assert "unprotected-setter" not in _shapes(src)

    def test_require_sender_is_quiet(self):
        src = """
        contract C {
            address owner;
            function setOwner(address o) external { require(msg.sender == owner); owner = o; }
        }
        """
        assert "unprotected-setter" not in _shapes(src)

    def test_view_is_not_a_setter(self):
        src = """
        contract C {
            address owner;
            function getOwner() external view returns (address) { return owner; }
        }
        """
        assert _shapes(src) == set()

    def test_local_named_fee_is_not_a_setter(self):
        # #1023 (FP): a *local* named `fee` in a permissionless swap is not a
        # privileged state write — only assignments to state vars count.
        src = """
        contract C {
            function swap(uint256 amountIn) external {
                uint256 fee = amountIn * 3 / 1000;
                _settle(amountIn - fee);
            }
        }
        """
        assert "unprotected-setter" not in _shapes(src)

    def test_local_shadow_declaration_is_not_a_setter(self):
        # #1023 (FP): a local declaration that shadows a state variable name is a
        # local, not a state write.
        src = """
        contract C {
            address owner;
            function ping() external {
                address owner = msg.sender;
                emit Pinged(owner);
            }
        }
        """
        assert "unprotected-setter" not in _shapes(src)

    def test_blacklist_require_is_not_auth(self):
        # #1023 (FN): an unrelated `require(msg.sender != blacklisted)` is not an
        # authorization check; the privileged setter must still be flagged.
        src = """
        contract C {
            address feeRecipient;
            address blacklisted;
            function setFeeRecipient(address r) external {
                require(msg.sender != blacklisted, "banned");
                feeRecipient = r;
            }
        }
        """
        assert "unprotected-setter" in _shapes(src)

    def test_privileged_mapping_write_flagged(self):
        # A single-subscript privileged mapping write with no caller check.
        src = """
        contract C {
            mapping(address => bool) blacklist;
            function ban(address u) external { blacklist[u] = true; }
        }
        """
        assert "unprotected-setter" in _shapes(src)


def test_to_dict_shape():
    src = "contract C { function initialize(address o) external { owner = o; } }"
    d = find_access_issues([("A.sol", src)])[0].to_dict()
    assert set(d) == {"shape", "file", "line", "snippet", "rationale"}
