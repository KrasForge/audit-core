"""Golden good/bad tests for the spec-conformance detector. (#1979)"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.spec_conformance_scan import (
    fold_into_static_analysis,
    scan_findings,
)


def _shapes(src: str) -> list[str]:
    return [f.detector for f in scan_findings([("T.sol", src)])]


# ── BAD: NatSpec-vs-code access contradiction (Karak F-002) ──────────────────

BAD_OWNER_VS_ROLE = """\
contract Vault {
    bytes32 public constant MANAGER_ROLE = keccak256("MANAGER_ROLE");

    /// @notice Allows the owner to change the manager address.
    function setManager(address m) external onlyRole(MANAGER_ROLE) {
        manager = m;
    }
}
"""

BAD_OWNER_VS_GOVERNANCE = """\
contract Params {
    /// @notice Only the owner can update the fee.
    function setFee(uint256 f) external onlyGovernance {
        fee = f;
    }
}
"""

BAD_ADMIN_VS_OPERATOR = """\
contract Ctrl {
    /// @dev Restricted to the admin.
    function pause() external onlyOperator {}
}
"""

# ── BAD: spec/incompleteness marker (Karak F-006) ────────────────────────────

BAD_SPEC_TODO = """\
contract Snap {
    function snapshot() external {
        // TODO: make the more recent snapshot compulsory before slashing
        _snap();
    }
}
"""

# ── GOOD: doc and code agree / no access claim / cosmetic TODO — stay quiet ──

GOOD_OWNER_MATCHES = """\
contract Vault {
    /// @notice Only the owner can pause the vault.
    function pause() external onlyOwner {}
}
"""

GOOD_OWNER_ROLE_MATCHES = """\
contract Vault {
    bytes32 public constant OWNER_ROLE = keccak256("OWNER_ROLE");
    /// @notice Allows the owner to sweep dust.
    function sweep() external onlyRole(OWNER_ROLE) {}
}
"""

GOOD_DESCRIPTIVE_MENTION = """\
contract Vault {
    /// @notice Returns the owner's accrued reward balance.
    function rewardOf(address u) external view returns (uint256) {
        return rewards[u];
    }
}
"""

GOOD_UNPROTECTED_NOT_OUR_JOB = """\
contract Vault {
    /// @notice Only the owner should call this.
    function risky() external {}   // no modifier -> access_scan's concern
}
"""

GOOD_NO_NATSPEC = """\
contract Vault {
    function setManager(address m) external onlyRole(MANAGER_ROLE) { manager = m; }
}
"""

GOOD_COSMETIC_TODO = """\
contract Vault {
    function f() external {
        // TODO: rename this variable later
        x = 1;
    }
}
"""


def test_bad_natspec_contradiction_flags():
    assert "natspec-access-contradiction" in _shapes(BAD_OWNER_VS_ROLE)
    assert "natspec-access-contradiction" in _shapes(BAD_OWNER_VS_GOVERNANCE)
    assert "natspec-access-contradiction" in _shapes(BAD_ADMIN_VS_OPERATOR)


def test_bad_spec_todo_flags():
    assert "spec-todo-marker" in _shapes(BAD_SPEC_TODO)


def test_good_fixtures_quiet():
    for src in (
        GOOD_OWNER_MATCHES, GOOD_OWNER_ROLE_MATCHES, GOOD_DESCRIPTIVE_MENTION,
        GOOD_UNPROTECTED_NOT_OUR_JOB, GOOD_NO_NATSPEC, GOOD_COSMETIC_TODO,
    ):
        assert _shapes(src) == [], src


def test_finding_shape_and_tag():
    findings = scan_findings([("Vault.sol", BAD_OWNER_VS_ROLE)])
    f = next(f for f in findings if f.detector == "natspec-access-contradiction")
    assert f.description.startswith("[spec-conformance]")
    assert "owner" in f.description and "manager" in f.description
    assert f.file == "Vault.sol"


def test_folds_into_static_analysis():
    findings = scan_findings([("Vault.sol", BAD_OWNER_VS_ROLE)])
    data = fold_into_static_analysis(None, findings)
    assert data["runs"][-1]["tool"] == "spec-conformance-scan"
    assert len(data["runs"][-1]["findings"]) >= 1


def test_malformed_input_does_not_crash():
    assert scan_findings(None) == []                     # type: ignore[arg-type]
    assert scan_findings([("only-one",)]) == []          # type: ignore[list-item]
    assert scan_findings([("T.sol", None)]) == []        # type: ignore[list-item]
    assert fold_into_static_analysis(None, [])["runs"][-1]["findings"] == []


# -- scan_repo wiring (#2583) ------------------------------------------------
# The `scan_repo` shell — the entire CLI/MCP entry path for this detector — had
# every body statement missed by the full suite, so a regression in how the repo
# is read (a changed gather_sources signature, a lost in-scope filter) would have
# reached a real audit with the detector silently finding nothing. "Empty" would
# have read as "clean". (#2583)


def test_scan_repo_reads_repo_sources(tmp_path):
    from audit_core.phases.p3_automated_triage.spec_conformance_scan import scan_repo

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Sample.sol").write_text(BAD_OWNER_VS_ROLE)
    findings = scan_repo(tmp_path)
    assert findings, "scan_repo found nothing in a repo the pure core flags"
    assert {f.detector for f in findings} == {
        f.detector for f in scan_findings([("src/Sample.sol", BAD_OWNER_VS_ROLE)])
    }


def test_scan_repo_on_an_empty_repo_is_quiet(tmp_path):
    from audit_core.phases.p3_automated_triage.spec_conformance_scan import scan_repo

    (tmp_path / "src").mkdir()
    assert scan_repo(tmp_path) == []


def test_scan_repo_folds_into_static_analysis(tmp_path):
    from audit_core.phases.p3_automated_triage.spec_conformance_scan import scan_repo

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Sample.sol").write_text(BAD_OWNER_VS_ROLE)
    data = fold_into_static_analysis(None, scan_repo(tmp_path))
    assert data["runs"], "the scan_repo path must reach static-analysis.json"
    assert data["runs"][-1]["findings"]


# -- declaration search must read comment-stripped code (#2600) --------------

DOC_MENTIONS_A_FUNCTION = """\
contract C {
    /// @notice Only the owner can rescue funds.
    /// @dev supersedes function rescueOld() from v1
    function rescue() external onlyRole(MANAGER_ROLE) {
        _rescue();
    }
}
"""


def test_function_mentioned_in_a_comment_is_not_a_declaration():
    # The contradiction loop searched `function (` against the RAW line, so a doc
    # line merely mentioning a function was taken for a declaration: the scan
    # emitted a second, duplicate finding anchored to the comment and naming
    # `rescueOld`, a function that does not exist in the file. An auditor chasing
    # a nonexistent function pays the same as for a missed bug. (#2600)
    findings = scan_findings([("T.sol", DOC_MENTIONS_A_FUNCTION)])
    contradictions = [
        f for f in findings if f.detector == "natspec-access-contradiction"
    ]
    assert len(contradictions) == 1, contradictions
    assert contradictions[0].line == 4, "must anchor to the declaration, not the doc"
    assert "rescueOld" not in contradictions[0].description


def test_doc_only_mention_without_any_declaration_stays_quiet():
    # Same raw-line confusion, without a real function underneath to borrow
    # enforcement from: a comment naming a function must produce nothing. (#2600)
    src = (
        "contract C {\n"
        "    /// @notice Only the owner may configure the vault.\n"
        "    /// @dev see function configure() on the peer chain\n"
        "    uint256 public cfg;\n"
        "}\n"
    )
    assert _shapes(src) == []


# -- spec markers in block comments (#2736) ----------------------------------

BAD_SPEC_TODO_BLOCK = """\
contract Snap {
    /* TODO: make the more recent snapshot compulsory before slashing */
    function snapshot() external { _snap(); }
}
"""

BAD_SPEC_TODO_NATSPEC_CONTINUATION = """\
contract Snap {
    /**
     * TODO: the more recent snapshot must be compulsory here
     */
    function snapshot() external { _snap(); }
}
"""

GOOD_COSMETIC_TODO_BLOCK = """\
contract Snap {
    /* TODO: rename this variable later */
    function snapshot() external {}
}
"""


def test_spec_marker_in_a_block_comment_is_seen():
    # `_SPEC_MARKER_RE` anchored on `//+`, which cannot match `/*` or a `*`
    # continuation line, so every requirement-bearing marker written in a block
    # or NatSpec comment was missed — the Karak F-006 seed silently dropped
    # while the scan still read as clean. (#2736)
    assert "spec-todo-marker" in _shapes(BAD_SPEC_TODO_BLOCK)
    assert "spec-todo-marker" in _shapes(BAD_SPEC_TODO_NATSPEC_CONTINUATION)


def test_block_spec_marker_snippet_stops_at_the_closing_delimiter():
    # A block marker's snippet must be the marker text, not the `*/` and the
    # live code that follows it on the same line. (#2736)
    from audit_core.phases.p3_automated_triage.spec_conformance_scan import (
        find_spec_conformance_issues,
    )

    src = (
        "contract Snap {\n"
        "    /* TODO: snapshot must be compulsory */ uint256 public x = 1;\n"
        "    function f() external {}\n"
        "}\n"
    )
    markers = [
        i for i in find_spec_conformance_issues([("T.sol", src)])
        if i.shape == "spec-todo-marker"
    ]
    assert len(markers) == 1, markers
    assert "*/" not in markers[0].snippet
    assert "uint256" not in markers[0].snippet


def test_cosmetic_block_todo_stays_quiet():
    # Widening the prefix must not widen the *scope*: a block-comment TODO with
    # no requirement word is still cosmetic and must not be seeded. (#2736)
    assert _shapes(GOOD_COSMETIC_TODO_BLOCK) == []


# ── shapes 3 & 4: a documented precondition the code does not enforce ────────

_MISO_SHAPE = """
pragma solidity 0.6.12;

contract DutchAuction {
    struct MarketStatus { uint128 commitmentsTotal; bool finalized; }
    MarketStatus public marketStatus;
    address payable public wallet;

    /// @notice Event for updating auction wallet. Needs to be before auction starts.
    event AuctionWalletUpdated(address wallet);

    /**
     * @notice Admin can set start and end time through this function.
     */
    function setAuctionTime(uint256 _startTime, uint256 _endTime) external {
        require(hasAdminRole(msg.sender));
        require(marketStatus.commitmentsTotal == 0, "already started");
        emit AuctionTimeUpdated(_startTime, _endTime);
    }

    /**
     * @notice Admin can set start and min price through this function.
     */
    function setAuctionPrice(uint256 _startPrice, uint256 _minimumPrice) external {
        require(hasAdminRole(msg.sender));
        require(marketStatus.commitmentsTotal == 0, "already started");
        emit AuctionPriceUpdated(_startPrice, _minimumPrice);
    }

    /**
     * @notice Admin can set the auction wallet through this function.
     */
    function setAuctionWallet(address payable _wallet) external {
        require(hasAdminRole(msg.sender));
        require(_wallet != address(0), "zero address");
        wallet = _wallet;
        emit AuctionWalletUpdated(_wallet);
    }
}
"""


class TestSiblingGuardAsymmetry:
    """The siblings ARE the spec. (#3348)

    On Sushi MISO `setAuctionTime` and `setAuctionPrice` both enforce
    `require(marketStatus.commitmentsTotal == 0)` while `setAuctionWallet` — the
    one that redirects the entire raise after bidders have committed — does not.
    Every detector in the p3 sweep walked past it.
    """

    def _shapes(self, src, name="DutchAuction.sol"):
        from audit_core.phases.p3_automated_triage.spec_conformance_scan import (
            find_spec_conformance_issues,
        )
        return [
            i for i in find_spec_conformance_issues([(name, src)])
            if i.shape == "sibling-guard-asymmetry"
        ]

    def test_catches_the_odd_sibling_out(self):
        issues = self._shapes(_MISO_SHAPE)
        assert len(issues) == 1
        assert issues[0].snippet == "setAuctionWallet"
        assert "commitmentsTotal == 0" in issues[0].rationale
        assert "setAuctionPrice" in issues[0].rationale

    def test_auth_guards_are_not_a_policy(self):
        """`require(hasAdminRole(msg.sender))` is shared by all three and is
        access control, not a state precondition — it must not be reported."""
        for issue in self._shapes(_MISO_SHAPE):
            assert "msg.sender" not in issue.rationale

    def test_uniform_family_is_silent(self):
        src = _MISO_SHAPE.replace(
            '        require(_wallet != address(0), "zero address");',
            '        require(_wallet != address(0), "zero address");\n'
            '        require(marketStatus.commitmentsTotal == 0, "already started");',
        )
        assert self._shapes(src) == []

    def test_family_below_threshold_is_silent(self):
        """Two functions are not evidence of a policy."""
        src = _MISO_SHAPE.replace("function setAuctionPrice", "function unrelated")
        assert self._shapes(src) == []


class TestNatspecPreconditionUnenforced:
    def _shapes(self, src, name="DutchAuction.sol"):
        from audit_core.phases.p3_automated_triage.spec_conformance_scan import (
            find_spec_conformance_issues,
        )
        return [
            i for i in find_spec_conformance_issues([(name, src)])
            if i.shape == "natspec-precondition-unenforced"
        ]

    def test_event_doc_states_the_precondition(self):
        """MISO states the rule on the EVENT, not on the setter."""
        issues = self._shapes(_MISO_SHAPE)
        assert [i.snippet for i in issues] == ["setAuctionWallet"]
        assert "before auction starts" in issues[0].rationale

    def test_a_state_guard_discharges_it(self):
        src = _MISO_SHAPE.replace(
            '        require(_wallet != address(0), "zero address");',
            '        require(marketStatus.commitmentsTotal == 0, "already started");',
        )
        assert self._shapes(src) == []

    def test_block_timestamp_counts_as_enforcement(self):
        """`require(block.timestamp <= deadline)` in a permit is real temporal
        enforcement even though `deadline` is a parameter."""
        src = """
        pragma solidity 0.6.12;
        contract T {
            /// @notice The signature must be used before it expires.
            function permit(uint256 deadline) external {
                require(block.timestamp <= deadline, "expired");
            }
        }
        """
        assert self._shapes(src, "T.sol") == []

    def test_view_functions_are_ignored(self):
        src = """
        pragma solidity 0.6.12;
        contract T {
            uint256 public total;
            /// @notice Must be called after the auction ends.
            function peek() external view returns (uint256) { return total; }
        }
        """
        assert self._shapes(src, "T.sol") == []
