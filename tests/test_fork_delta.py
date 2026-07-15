"""Lock-in tests for fork-delta hunk provenance (#957).

``diff_sources`` reports every hunk against fork line numbers, including pure
removals, which are anchored to the fork-side position where the removed
content used to be. This mirrors the ``ForkHunk.start_line`` contract ("1-based
line in the fork file") and the ``file:start-end`` locators emitted by
``review_order``. A prior insertion shifts the fork index off the base index so
the two provenances are distinguishable.
"""

from __future__ import annotations

from audit_core.keccak import function_selector
from audit_core.phases.p1_fingerprinting.fork_delta import (
    _RISK_WEIGHTS,
    _canonical_params,
    diff_sources,
    extract_selectors,
    rank_hunks,
    risk_tags,
)


def test_pure_removal_uses_fork_side_line_number():
    # Fork inserts one line before removing "b", so the fork index (3) diverges
    # from the base index (2) of the removed line.
    base = "a\nb\nc\n"
    fork = "x\na\nc\n"
    hunks = diff_sources(base, fork, "f.sol")

    removed = [h for h in hunks if h.kind == "removed"]
    assert len(removed) == 1
    hunk = removed[0]

    # Fork-side provenance: the position where "b" used to be after the insert.
    # A base-side (i1 + 1) provenance would report line 2 instead.
    assert hunk.start_line == 3
    assert hunk.end_line == 3
    # Snippet still comes from the base (the removed content).
    assert hunk.snippet == "b"


# -- #1804: an inline comment in a hunk must not zero its risk tags ----------


_COMMENTED_VALUE_HUNK_BASE = "contract C {\n    function f() external {\n    }\n}\n"
_COMMENTED_VALUE_HUNK_FORK = (
    "contract C {\n"
    "    function f() external {\n"
    "        // mint reward\n"
    "        balances[to] += amt;\n"
    "        token.transfer(to, amt);\n"
    "    }\n"
    "}\n"
)


def test_inline_comment_does_not_blank_risk_snippet():
    # An added hunk whose first line is a ``//`` comment. Before the fix,
    # _snippet joined the lines and risk_tags' ``//.*$`` deleted everything from
    # the comment to the end, zeroing the risk tags of a value-moving change.
    hunks = diff_sources(
        _COMMENTED_VALUE_HUNK_BASE, _COMMENTED_VALUE_HUNK_FORK, "C.sol"
    )
    added = [h for h in hunks if h.kind == "added"]
    assert added, "the injected body produced no added hunk"

    snippet = added[0].snippet
    # The value-moving code survives; the comment does not swallow it.
    assert "token.transfer(to, amt);" in snippet
    assert snippet.lstrip().startswith("balances")  # comment stripped, not code

    tags = risk_tags(snippet)
    assert "value" in tags  # was () before the fix


def test_inline_comment_hunk_keeps_its_rank_score():
    # The headline symptom: the value change must not sink to the kind weight.
    hunks = diff_sources(
        _COMMENTED_VALUE_HUNK_BASE, _COMMENTED_VALUE_HUNK_FORK, "C.sol"
    )
    added = [h for h in hunks if h.kind == "added"]
    top = rank_hunks(added)[0]
    assert "value" in top.risk_tags
    # value (4.0) + added kind (1.0); before the fix this collapsed to ~1.0.
    assert top.score >= _RISK_WEIGHTS["value"]


# -- #1804: substring visibility test mislabels internal functions -----------


def test_internal_function_with_external_return_name_is_not_a_selector():
    src = (
        "contract C {\n"
        "    function _f() internal returns (uint256 externalId) { }\n"
        "    function g() external returns (uint256) { }\n"
        "}\n"
    )
    sels = extract_selectors(src)
    # The genuinely external function is included.
    assert function_selector("g()") in sels
    # The internal one is not, despite "external" appearing in its return name.
    assert function_selector("_f()") not in sels


def test_internal_function_with_public_return_name_is_not_a_selector():
    src = (
        "contract C {\n"
        "    function _p() internal returns (address publicVault) { }\n"
        "}\n"
    )
    assert function_selector("_p()") not in extract_selectors(src)


# -- #1804: user-defined types must map to their ABI encoding ----------------


def test_extract_selectors_resolves_user_defined_types():
    src = (
        "interface IERC20 { }\n"
        "enum Status { Open, Closed }\n"
        "contract C {\n"
        "    function swap(IERC20 t, uint256 a) external { }\n"
        "    function setStatus(Status s) external { }\n"
        "}\n"
    )
    sels = extract_selectors(src)
    # Contract/interface -> address, enum -> uint8, so the derived selector
    # matches the on-chain (registry) one.
    assert function_selector("swap(address,uint256)") in sels
    assert function_selector("setStatus(uint8)") in sels
    # The unresolved forms must NOT be what gets used.
    assert function_selector("swap(IERC20,uint256)") not in sels
    assert function_selector("setStatus(Status)") not in sels


def test_canonical_params_maps_user_defined_types():
    udts = {"IERC20": "address", "Status": "uint8"}
    assert _canonical_params("IERC20 t, uint256 a", udts) == "address,uint256"
    assert _canonical_params("Status s", udts) == "uint8"
    # Array suffixes are preserved through the resolution.
    assert _canonical_params("IERC20[] memory ts", udts) == "address[]"
    # Backward compatible: without a udts map, elementary aliases still resolve
    # and user-defined names are left untouched.
    assert _canonical_params("uint x, IERC20 t") == "uint256,IERC20"


def test_gather_sources_survives_skip_named_parent_dir(tmp_path):
    # Repo checked out under a parent dir named "test"/"lib"/"out" must NOT make
    # every in-scope source match _SKIP_DIRS — the skip check is repo-relative.
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    repo = tmp_path / "test" / "proj"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "A.sol").write_text("contract A { function f() external {} }")
    (repo / "src" / "lib" / "Dep.sol").parent.mkdir(parents=True)
    (repo / "src" / "lib" / "Dep.sol").write_text("contract Dep {}")
    out = gather_sources(repo)
    names = {rel for rel, _ in out}
    assert "src/A.sol" in names            # in-scope source kept
    assert "src/lib/Dep.sol" not in names  # real in-repo lib/ still skipped
