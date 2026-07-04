"""Tests for the proxy-safety detectors (#334)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.proxy_scan import find_proxy_issues


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_proxy_issues([("P.sol", src)])}


class TestDisableInitializers:
    def test_missing_disable_flags(self):
        src = """
        contract V is Initializable {
            uint256 public x;
            function initialize() external initializer { x = 1; }
            uint256[50] private __gap;
        }
        """
        assert "missing-disable-initializers" in _shapes(src)

    def test_disable_present_is_quiet(self):
        src = """
        contract V is Initializable {
            uint256[50] private __gap;
            constructor() { _disableInitializers(); }
            function initialize() external initializer {}
        }
        """
        assert "missing-disable-initializers" not in _shapes(src)

    def test_non_upgradeable_quiet(self):
        assert _shapes("contract V { function f() external {} }") == set()


class TestStorageGap:
    def test_missing_gap_flags(self):
        src = """
        contract V is Initializable {
            uint256 public x;
            constructor() { _disableInitializers(); }
            function initialize() external initializer {}
        }
        """
        assert "missing-storage-gap" in _shapes(src)

    def test_gap_present_is_quiet(self):
        src = """
        contract V is Initializable {
            uint256 public x;
            uint256[50] private __gap;
            constructor() { _disableInitializers(); }
            function initialize() external initializer {}
        }
        """
        assert "missing-storage-gap" not in _shapes(src)


class TestArbitraryDelegatecall:
    def test_param_target_flags(self):
        src = """
        contract Proxy {
            function exec(address target, bytes calldata data) external {
                target.delegatecall(data);
            }
        }
        """
        assert "arbitrary-delegatecall" in _shapes(src)

    def test_immutable_target_is_quiet(self):
        src = """
        contract Proxy {
            address immutable IMPL;
            function exec(bytes calldata data) external {
                IMPL.delegatecall(data);
            }
        }
        """
        assert "arbitrary-delegatecall" not in _shapes(src)

    def test_no_delegatecall_quiet(self):
        assert "arbitrary-delegatecall" not in _shapes(
            "contract C { function f() external {} }")


class TestUpgradeAuthorization:
    def test_empty_body_flags(self):
        src = """
        contract V is UUPSUpgradeable {
            function _authorizeUpgrade(address) internal override {}
        }
        """
        assert "unprotected-upgrade-authorization" in _shapes(src)

    def test_modifier_guard_is_quiet(self):
        src = """
        contract V is UUPSUpgradeable {
            function _authorizeUpgrade(address) internal override onlyOwner {}
        }
        """
        assert "unprotected-upgrade-authorization" not in _shapes(src)

    def test_body_require_guard_is_quiet(self):
        src = """
        contract V is UUPSUpgradeable {
            function _authorizeUpgrade(address newImpl) internal override {
                require(msg.sender == admin, "not admin");
            }
        }
        """
        assert "unprotected-upgrade-authorization" not in _shapes(src)

    def test_abstract_declaration_is_quiet(self):
        src = """
        abstract contract Base {
            function _authorizeUpgrade(address) internal virtual;
        }
        """
        assert "unprotected-upgrade-authorization" not in _shapes(src)

    def test_no_authorize_upgrade_quiet(self):
        assert "unprotected-upgrade-authorization" not in _shapes(
            "contract C { function f() external {} }")


def test_to_dict_shape():
    src = "contract V is Initializable { uint256 x; function initialize() external initializer {} }"
    d = find_proxy_issues([("P.sol", src)])[0].to_dict()
    assert set(d) == {"shape", "file", "line", "snippet", "rationale"}
