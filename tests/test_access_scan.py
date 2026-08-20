"""Regression tests for the access-control pass comment/string stripping (#1869).

The golden fixtures for ``find_access_issues`` live in ``test_access_detectors.py``;
this file covers the #1869 fix: ``find_access_issues`` used to scan raw source, so
function-shaped code parked in a comment tripped the detectors. Two reproduced FPs:
``// example: function initialize() public { owner = msg.sender; }`` fired
``unprotected-initializer``, and ``// ... require(tx.origin == owner) ...`` fired
``tx-origin-auth``. ``strip_noncode`` now blanks comments/strings first while
preserving byte offsets, so reported line numbers still hold.

It also covers two later fixes to the same pass: the auth-modifier whitelist
(#2563) and the initializer-name pattern (#2649).
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.access_scan import (
    find_access_issues,
    scan_findings,
)


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_access_issues([("A.sol", src)])}


class TestInitializerCommentStripping:
    def test_line_comment_initializer_quiet(self):
        # #1869: the exact FP the issue names — a function-shaped example in a
        # line comment must not fire unprotected-initializer.
        src = """
        contract C {
            // example: function initialize() public { owner = msg.sender; }
            function ok() external pure {}
        }
        """
        assert _shapes(src) == set()

    def test_block_comment_initializer_quiet(self):
        src = """
        contract C {
            /* function initialize(address o) external { owner = o; } */
            function ok() external pure {}
        }
        """
        assert _shapes(src) == set()

    def test_multiline_block_comment_initializer_quiet(self):
        src = """
        contract C {
            /*
             * function initialize(address o) public {
             *     owner = o;
             * }
             */
            function ok() external pure {}
        }
        """
        assert _shapes(src) == set()

    def test_natspec_initializer_quiet(self):
        src = """
        contract C {
            /** @dev function initialize() public { owner = msg.sender; } */
            function ok() external pure {}
        }
        """
        assert _shapes(src) == set()


class TestTxOriginCommentStripping:
    def test_line_comment_tx_origin_quiet(self):
        # #1869: the other reproduced FP — a warning-style comment mentioning
        # tx.origin == owner must not fire tx-origin-auth.
        src = """
        contract C {
            function withdraw() external {
                // never write require(tx.origin == owner) here
                pay();
            }
        }
        """
        assert _shapes(src) == set()

    def test_block_comment_tx_origin_quiet(self):
        src = """
        contract C {
            function withdraw() external {
                /* if (tx.origin == owner) { pay(); } */
                _pay();
            }
        }
        """
        assert _shapes(src) == set()


class TestOverStrippingGuards:
    def test_live_initializer_still_flagged(self):
        assert "unprotected-initializer" in _shapes(
            "contract C { function initialize(address o) external { owner = o; } }")

    def test_live_tx_origin_still_flagged(self):
        assert "tx-origin-auth" in _shapes(
            "contract C { function withdraw() external {"
            " require(tx.origin == owner); pay(); } }")

    def test_live_setter_still_flagged(self):
        assert "unprotected-setter" in _shapes(
            "contract C { address owner;"
            " function setOwner(address o) external { owner = o; } }")

    def test_commented_and_live_initializer_only_live_fires(self):
        # A commented-out initializer and a real one: only the live one fires,
        # and exactly once.
        src = """
        contract C {
            // function initialize(address o) external { owner = o; }
            function initialize(address o) external { owner = o; }
        }
        """
        issues = [i for i in find_access_issues([("A.sol", src)])
                  if i.shape == "unprotected-initializer"]
        assert len(issues) == 1


class TestOffsetPreservation:
    def test_line_number_unchanged_by_stripping(self):
        # strip_noncode blanks spans to same-length spaces and keeps newlines, so
        # a multi-line comment above the live initializer must not shift its line.
        src = (
            "contract C {\n"                              # line 1
            "    /* function initialize() public {\n"     # line 2
            "         owner = msg.sender;\n"              # line 3 (inside comment)
            "    } */\n"                                  # line 4
            "    function initialize(address o) external { owner = o; }\n"  # line 5
            "}\n"
        )
        issues = [i for i in find_access_issues([("A.sol", src)])
                  if i.shape == "unprotected-initializer"]
        assert len(issues) == 1
        assert issues[0].line == 5


class TestAuthModifierRecognition:
    def test_oz_v5_restricted_is_quiet(self):
        # #2563: an OpenZeppelin v5 AccessManaged setter guarded by `restricted`
        # was reported as unprotected-setter — the auth whitelist only knew a
        # fixed list of `only*` names, so idiomatic OZ v5 code produced a false
        # "anyone can change the treasury" alarm.
        src = """
        contract Market is AccessManaged {
            address public treasury;
            function setTreasury(address t) external restricted { treasury = t; }
        }
        """
        assert "unprotected-setter" not in _shapes(src)

    def test_solmate_requires_auth_is_quiet(self):
        # #2563: solmate/solady `Auth` guards with `requiresAuth`; it was not in
        # the whitelist either, so every Auth-derived setter fired.
        src = """
        contract Market is Auth {
            address public treasury;
            function setTreasury(address t) public virtual requiresAuth {
                treasury = t;
            }
        }
        """
        assert "unprotected-setter" not in _shapes(src)

    def test_project_specific_only_modifier_is_quiet(self):
        # #2563: the whitelist named onlyOwner/onlyRole/... literally, so a
        # project-local `onlyGov` / `onlyDAO` — unmistakably an auth modifier —
        # still fired.
        for mod in ("onlyGov", "onlyDAO", "onlyTimelock"):
            src = f"""
            contract C {{
                address owner;
                function setOwner(address o) external {mod} {{ owner = o; }}
            }}
            """
            assert "unprotected-setter" not in _shapes(src), mod

    def test_restricted_initializer_is_quiet(self):
        # #2563: the initializer arm reads the same modifier section, so an
        # AccessManaged-guarded initializer must be quiet there too.
        src = """
        contract C {
            function initialize(address o) external restricted { owner = o; }
        }
        """
        assert "unprotected-initializer" not in _shapes(src)

    def test_restricted_in_body_is_not_auth(self):
        # #2563: the generic shape holds only in the modifier section. In a body
        # `restricted[msg.sender]` is a blacklist lookup, not authorization —
        # treating it as a guard would silently drop a real unprotected setter.
        src = """
        contract C {
            address owner;
            mapping(address => bool) restricted;
            function setOwner(address o) external {
                require(!restricted[msg.sender], "banned");
                owner = o;
            }
        }
        """
        assert "unprotected-setter" in _shapes(src)


class TestInitializerNameMatching:
    def test_bare_init_is_an_initializer(self):
        # #2649: `init(...)` is the canonical minimal-proxy/clone initializer,
        # but the name pattern demanded a leading underscore, so a completely
        # unprotected `init` — anyone can call it and seize the clone — was
        # never reported at all.
        src = """
        contract Vault {
            address public asset;
            uint256 public cap;
            function init(address _asset, uint256 _cap) external {
                asset = _asset;
                cap = _cap;
            }
        }
        """
        assert "unprotected-initializer" in _shapes(src)

    def test_underscored_init_still_flagged(self):
        # The widening must keep the names the old pattern did match.
        for name in ("_init", "__init", "initialize", "initialise"):
            src = f"contract C {{ function {name}(address o) public {{ owner = o; }} }}"
            assert "unprotected-initializer" in _shapes(src), name

    def test_guarded_bare_init_is_quiet(self):
        # A bare `init` carrying the `initializer` modifier is protected.
        src = """
        contract Vault {
            function init(address o) external initializer { owner = o; }
        }
        """
        assert "unprotected-initializer" not in _shapes(src)

    def test_initiate_is_not_an_initializer(self):
        # #2649 (guard): widening `init` must not swallow every `initiate*`. A
        # permissionless `initiateWithdrawal` is normal protocol flow, and a
        # false "anyone can seize the contract" costs the auditor as much as a
        # missed bug.
        src = """
        contract C {
            mapping(address => uint256) pending;
            function initiateWithdrawal(uint256 amt) external {
                pending[msg.sender] += amt;
            }
        }
        """
        assert _shapes(src) == set()


class TestScanFindings:
    def test_scan_findings_ignores_commented_initializer(self):
        src = """
        contract C {
            // function initialize() public { owner = msg.sender; }
            function ok() external pure {}
        }
        """
        assert scan_findings([("A.sol", src)]) == []


class TestInBodyAuthHelperCall:
    """#3777: the second copy of the p1 control-plane blind spot.

    ``_AUTH_GUARD_RE`` is a closed list of literal spellings, so a GMX-v1 fork's
    ``function setPriceFeed(address p) external { _onlyGov(); priceFeed = p; }``
    matched none of them and was reported HIGH as an unprotected setter.
    """

    _FORK = """
    contract Vault {
        address public gov;
        address public priceFeed;
        address public feeAdmin;

        function setPriceFeed(address p) external { _onlyGov(); priceFeed = p; }
        function setFeeAdmin(address f) external { _onlyGov(); feeAdmin = f; }
        function setAnyoneCanCall(address p) external { priceFeed = p; }

        // we have this validation as a function instead of a modifier to
        // reduce contract size
        function _onlyGov() private view { _validate(msg.sender == gov, 53); }
        function _validate(bool c, uint256 e) private view { require(c); }
    }
    """

    def _flagged(self, src: str) -> set[str]:
        return {i.snippet for i in find_access_issues([("A.sol", src)])
                if i.shape == "unprotected-setter"}

    def test_helper_call_is_a_caller_check(self):
        flagged = self._flagged(self._FORK)
        assert "function setPriceFeed" not in flagged
        assert "function setFeeAdmin" not in flagged

    def test_real_unprotected_setter_still_flagged(self):
        # #3777 (guard): the setter that calls no helper must survive the fix.
        assert "function setAnyoneCanCall" in self._flagged(self._FORK)

    def test_helper_resolved_by_body_not_by_name(self):
        # #3777 (guard): `_onlyRecent` never reads msg.sender, so it is not a
        # caller check and the setter stays flagged.
        src = """
        contract C {
            address public owner;
            uint256 start;
            function setOwner(address o) external { _onlyRecent(); owner = o; }
            function _onlyRecent() private view { require(block.timestamp > start); }
        }
        """
        assert "function setOwner" in self._flagged(src)
