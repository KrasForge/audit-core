"""Tests for the parallel-array length-mismatch detector (#3.1.55).

Positives cover the dominant shapes — an airdrop over ``(recipients, amounts)``,
a batch-governance ``execute(targets, values, calldatas)``, memory arrays under a
``while`` loop, and three-array co-indexing. Negatives cover every safe idiom the
pass must stay quiet on: an explicit ``==`` length check, the ``!=`` revert form,
a single array, two arrays indexed by *different* loop variables, a fixed-index
access with no loop, and the ERC-1155 ``*batch*`` ids/amounts case that
``nft_scan`` deliberately owns.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.array_length_scan import (
    find_array_length_issues,
    fold_into_static_analysis,
    scan_findings,
)

# ── positives ──────────────────────────────────────────────────────────────

AIRDROP = """
contract Air {
    IERC20 token;
    function airdrop(address[] calldata recipients, uint256[] calldata amounts) external {
        for (uint256 i; i < recipients.length; ++i) {
            token.transfer(recipients[i], amounts[i]);
        }
    }
}
"""

GOV_EXECUTE = """
contract Gov {
    function execute(address[] calldata targets, uint256[] calldata values, bytes[] calldata payloads) external {
        for (uint256 i; i < targets.length; ++i) {
            (bool ok, ) = targets[i].call{value: values[i]}(payloads[i]);
            require(ok);
        }
    }
}
"""

MEMORY_WHILE = """
contract M {
    function pay(address[] memory to, uint256[] memory amt) public {
        uint256 i;
        while (i < to.length) {
            _send(to[i], amt[i]);
            i++;
        }
    }
    function _send(address, uint256) internal {}
}
"""

# ── negatives ──────────────────────────────────────────────────────────────

LENGTH_EQ = """
contract Air {
    IERC20 token;
    function airdrop(address[] calldata recipients, uint256[] calldata amounts) external {
        require(recipients.length == amounts.length, "length mismatch");
        for (uint256 i; i < recipients.length; ++i) {
            token.transfer(recipients[i], amounts[i]);
        }
    }
}
"""

LENGTH_NEQ_REVERT = """
contract Air {
    IERC20 token;
    error LengthMismatch();
    function airdrop(address[] calldata recipients, uint256[] calldata amounts) external {
        if (recipients.length != amounts.length) revert LengthMismatch();
        for (uint256 i; i < recipients.length; ++i) {
            token.transfer(recipients[i], amounts[i]);
        }
    }
}
"""

SINGLE_ARRAY = """
contract S {
    IERC20 token;
    function pull(address[] calldata recipients) external {
        for (uint256 i; i < recipients.length; ++i) {
            token.transfer(recipients[i], 1);
        }
    }
}
"""

DIFFERENT_INDICES = """
contract D {
    uint256 sum;
    function f(uint256[] calldata a, uint256[] calldata b) external {
        for (uint256 i; i < a.length; ++i) { sum += a[i]; }
        for (uint256 j; j < b.length; ++j) { sum += b[j]; }
    }
}
"""

NO_LOOP = """
contract N {
    function f(address[] calldata a, uint256[] calldata b) external {
        _g(a[0], b[0]);
    }
    function _g(address, uint256) internal {}
}
"""

ERC1155_BATCH = """
contract E {
    function safeBatchTransferFrom(address from, address to, uint256[] calldata ids, uint256[] calldata amounts, bytes calldata data) external {
        for (uint256 i; i < ids.length; ++i) {
            _move(from, to, ids[i], amounts[i]);
        }
    }
    function _move(address, address, uint256, uint256) internal {}
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_array_length_issues([("T.sol", src)])}


class TestPositives:
    def test_airdrop_flagged(self):
        assert _shapes(AIRDROP) == {"mismatched-array-length"}

    def test_governance_execute_flagged(self):
        assert _shapes(GOV_EXECUTE) == {"mismatched-array-length"}

    def test_memory_while_loop_flagged(self):
        assert _shapes(MEMORY_WHILE) == {"mismatched-array-length"}

    def test_rationale_names_the_arrays(self):
        issue = find_array_length_issues([("T.sol", AIRDROP)])[0]
        assert "recipients" in issue.rationale and "amounts" in issue.rationale

    def test_three_arrays_all_reported(self):
        issue = find_array_length_issues([("T.sol", GOV_EXECUTE)])[0]
        for name in ("targets", "values", "payloads"):
            assert name in issue.rationale


class TestNegatives:
    def test_safe_idioms_are_silent(self):
        for label, src in [
            ("length-eq", LENGTH_EQ),
            ("length-neq-revert", LENGTH_NEQ_REVERT),
            ("single-array", SINGLE_ARRAY),
            ("different-indices", DIFFERENT_INDICES),
            ("no-loop", NO_LOOP),
            ("erc1155-batch-deferred-to-nft-scan", ERC1155_BATCH),
        ]:
            assert find_array_length_issues([(f"{label}.sol", src)]) == [], label

    def test_comment_only_length_check_still_flags(self):
        # strip_noncode blanks comments, so a length check that lives only in a
        # comment is not a real guard.
        src = """
contract Air {
    IERC20 token;
    function airdrop(address[] calldata recipients, uint256[] calldata amounts) external {
        // require(recipients.length == amounts.length);  -- TODO
        for (uint256 i; i < recipients.length; ++i) {
            token.transfer(recipients[i], amounts[i]);
        }
    }
}
"""
        assert _shapes(src) == {"mismatched-array-length"}


class TestFindingMetadata:
    def test_severity_confidence_tag_line(self):
        f = next(
            f for f in scan_findings([("m.sol", AIRDROP)])
            if f.detector == "mismatched-array-length")
        assert f.severity == "medium"
        assert f.confidence == "medium"
        assert f.description.startswith("[array-length]")
        assert f.line > 0

    def test_issue_to_dict_shape(self):
        issue = find_array_length_issues([("T.sol", AIRDROP)])[0]
        assert set(issue.to_dict()) == {
            "shape", "file", "line", "snippet", "rationale"}
        assert issue.snippet == "function airdrop"


class TestFold:
    def test_fold_appends_a_run(self):
        data = fold_into_static_analysis(None, scan_findings([("m.sol", AIRDROP)]))
        run = next(r for r in data["runs"] if r["tool"] == "array-length-scan")
        assert run["findings"]

    def test_fold_preserves_existing_runs(self):
        base = fold_into_static_analysis(None, scan_findings([("m.sol", AIRDROP)]))
        merged = fold_into_static_analysis(
            base, scan_findings([("a.sol", GOV_EXECUTE)]))
        assert sum(
            1 for r in merged["runs"] if r["tool"] == "array-length-scan") == 2


# -- scan_repo wiring (#2583) ------------------------------------------------
# The `scan_repo` shell — the entire CLI/MCP entry path for this detector — had
# every body statement missed by the full suite, so a regression in how the repo
# is read (a changed gather_sources signature, a lost in-scope filter) would have
# reached a real audit with the detector silently finding nothing. "Empty" would
# have read as "clean". (#2583)


def test_scan_repo_reads_repo_sources(tmp_path):
    from audit_core.phases.p3_automated_triage.array_length_scan import scan_repo

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Sample.sol").write_text(AIRDROP)
    findings = scan_repo(tmp_path)
    assert findings, "scan_repo found nothing in a repo the pure core flags"
    assert {f.detector for f in findings} == {
        f.detector for f in scan_findings([("src/Sample.sol", AIRDROP)])
    }


def test_scan_repo_on_an_empty_repo_is_quiet(tmp_path):
    from audit_core.phases.p3_automated_triage.array_length_scan import scan_repo

    (tmp_path / "src").mkdir()
    assert scan_repo(tmp_path) == []


def test_scan_repo_folds_into_static_analysis(tmp_path):
    from audit_core.phases.p3_automated_triage.array_length_scan import scan_repo

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Sample.sol").write_text(AIRDROP)
    data = fold_into_static_analysis(None, scan_repo(tmp_path))
    assert data["runs"], "the scan_repo path must reach static-analysis.json"
    assert data["runs"][-1]["findings"]


# -- the guard must tie the co-indexed arrays together (#2678) ----------------
# The old `_LENGTH_CHECK_RE` matched *any* `.length ==` / `.length !=` and vetoed
# the whole function on it, so an unrelated bound on one array silenced the pass.


def test_non_empty_guard_does_not_silence_the_pass():
    # `if (to.length == 0) revert EmptyArray();` says nothing about `amt`, yet it
    # matched the old one-sided `.length ==` pattern and silenced the detector on
    # a textbook unguarded airdrop — a missed bug on a real batch entry point.
    # (#2678)
    src = """
contract Air {
    IERC20 token;
    error EmptyArray();
    function airdrop(address[] calldata to, uint256[] calldata amt) external {
        if (to.length == 0) revert EmptyArray();
        for (uint256 i; i < to.length; ++i) {
            token.transfer(to[i], amt[i]);
        }
    }
}
"""
    assert _shapes(src) == {"mismatched-array-length"}


def test_batch_size_bound_on_one_array_does_not_silence_the_pass():
    # A max-batch bound (`amt.length == MAX_BATCH`) constrains one array only; the
    # other is still free to be a different length. (#2678)
    src = """
contract Air {
    IERC20 token;
    uint256 constant MAX_BATCH = 100;
    function airdrop(address[] calldata to, uint256[] calldata amt) external {
        require(amt.length == MAX_BATCH, "too big");
        for (uint256 i; i < to.length; ++i) {
            token.transfer(to[i], amt[i]);
        }
    }
}
"""
    assert _shapes(src) == {"mismatched-array-length"}


def test_third_co_indexed_array_left_out_of_the_check_is_flagged():
    # `require(a.length == b.length)` leaves `c` — co-indexed by the same `i` —
    # unchecked. The old whole-function veto dropped the function on the first
    # length check it saw, hiding the array the guard forgot. (#2678)
    src = """
contract Gov {
    function exec(address[] calldata a, uint256[] calldata b, bytes[] calldata c) external {
        require(a.length == b.length, "len");
        for (uint256 i; i < a.length; ++i) {
            (bool ok, ) = a[i].call{value: b[i]}(c[i]);
            require(ok);
        }
    }
}
"""
    issue = find_array_length_issues([("T.sol", src)])[0]
    # the suggested check must name a pair the guard actually leaves untied
    assert "a.length == c.length" in issue.rationale


def test_transitive_length_check_stays_silent():
    # `a.length == b.length && b.length == c.length` ties all three; resolving the
    # guard pair-by-pair must not invent a finding for the (a, c) pair. (#2678)
    src = """
contract Gov {
    function exec(address[] calldata a, uint256[] calldata b, bytes[] calldata c) external {
        require(a.length == b.length && b.length == c.length, "len");
        for (uint256 i; i < a.length; ++i) {
            (bool ok, ) = a[i].call{value: b[i]}(c[i]);
            require(ok);
        }
    }
}
"""
    assert find_array_length_issues([("T.sol", src)]) == []


def test_shared_length_bound_stays_silent():
    # Both arrays pinned to the same bound (`n`, in either operand order) are as
    # tied as `a.length == b.length` — withhold rather than emit a false alarm.
    # (#2678)
    src = """
contract Gov {
    function exec(address[] calldata a, uint256[] calldata b, uint256 n) external {
        require(a.length == n, "a");
        require(n == b.length, "b");
        for (uint256 i; i < n; ++i) {
            _go(a[i], b[i]);
        }
    }
    function _go(address, uint256) internal {}
}
"""
    assert find_array_length_issues([("T.sol", src)]) == []
