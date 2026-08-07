"""Lock-in tests for fork-delta hunk provenance (#957).

``diff_sources`` reports every hunk against fork line numbers, including pure
removals, which are anchored to the fork-side position where the removed
content used to be. This mirrors the ``ForkHunk.start_line`` contract ("1-based
line in the fork file") and the ``file:start-end`` locators emitted by
``review_order``. A prior insertion shifts the fork index off the base index so
the two provenances are distinguishable.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from audit_core.keccak import function_selector
from audit_core.phases.p1_fingerprinting.fork_delta import (
    _MIN_BASE_SELECTORS,
    _RISK_WEIGHTS,
    ForkBase,
    ForkBaseContract,
    ForkHunk,
    ForkMatch,
    ScoredHunk,
    _canonical_params,
    _contract_name,
    _public_var_signatures,
    base_source,
    declares_implementation,
    diff_sources,
    extract_selectors,
    fork_base_index,
    gather_sources,
    identify_forks,
    load_fork_bases,
    match_contract,
    rank_hunks,
    review_order,
    risk_tags,
    run_fork_delta,
    score_hunk,
)
from audit_core.phases.p1_fingerprinting.similarity_fingerprint import source_hash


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


# -- #2672: risk tags must be derived from the whole hunk, not the 200-char cut


_LONG_INJECT = (
    "    function emergencyWithdraw(address token, address to, uint amount) external {\n"
    "        require(amount > 0, 'UniswapV2: ZERO');\n"
    "        require(to != address(0), 'UniswapV2: ZERO_ADDRESS');\n"
    "        uint bal = balanceOf[msg.sender];\n"
    "        require(bal >= amount, 'UniswapV2: INSUFFICIENT');\n"
    "        balanceOf[msg.sender] = bal - amount;\n"
    "        IERC20(token).transfer(to, amount);\n"
    "    }\n\n"
)


def _backdoored_erc20() -> str:
    """UniswapV2ERC20 with a long injected withdrawal plus a cosmetic rename."""
    base = base_source("uniswap-v2-core", "1.0.0", "UniswapV2ERC20")
    fork = base.replace(
        "    function _mint(address to, uint value) internal {",
        _LONG_INJECT + "    function _mint(address to, uint value) internal {",
    )
    return fork.replace("symbol = 'UNI-V2'", "symbol = 'UNI-V2-FORK'")


def test_risk_tags_see_past_the_displayed_snippet_truncation():
    # The injected backdoor's ``IERC20(token).transfer(to, amount);`` sits past
    # char 200 of the hunk, so deriving the risk tags from the truncated snippet
    # scored a permissionless withdrawal 1.0 with riskTags [] — the one hunk the
    # phase exists to surface, ranked below a symbol rename. (#2672)
    art = run_fork_delta([("src/Token.sol", _backdoored_erc20())])
    hunks = art["forks"][0]["changedHunks"]
    injected = next(h for h in hunks if "emergencyWithdraw" in h["snippet"])

    assert "value" in injected["riskTags"]
    # The tag came from beyond the display cut: the emitted snippet is truncated
    # and no longer contains the value-moving call at all.
    assert len(injected["snippet"]) <= 200
    assert ".transfer(" not in injected["snippet"]


def test_injected_backdoor_leads_review_order_over_symbol_rename():
    # Headline contract of the module: "the single highest-risk change to read
    # first is at the top". The cosmetic rename used to be reviewOrder[0]. (#2672)
    art = run_fork_delta([("src/Token.sol", _backdoored_erc20())])
    hunks = art["forks"][0]["changedHunks"]
    injected = next(h for h in hunks if "emergencyWithdraw" in h["snippet"])
    locator = f"src/Token.sol:{injected['startLine']}-{injected['endLine']}"
    assert art["reviewOrder"][0] == locator


# -- #2677: a replace hunk must be scored on what the fork took away ---------


_COMMENTED_AUTH_BASE = (
    "contract C {\n"
    "    function withdraw(uint256 a) external {\n"
    '        require(msg.sender == owner, "not owner");\n'
    "        token.transfer(msg.sender, a);\n"
    "    }\n"
    "}\n"
)
_COMMENTED_AUTH_FORK = _COMMENTED_AUTH_BASE.replace(
    '        require(msg.sender == owner, "not owner");',
    '        // require(msg.sender == owner, "not owner");',
)


def test_commented_out_auth_check_keeps_its_risk_tags():
    # The archetypal fork backdoor: the base's authorization check commented out.
    # The fork side of the replace strips to "", so the hunk used to carry an
    # empty snippet, no risk tags and only the kind weight (1.0) — the auditor
    # saw a blank location with nothing saying an auth check died. (#2677)
    hunks = diff_sources(_COMMENTED_AUTH_BASE, _COMMENTED_AUTH_FORK, "C.sol")
    assert len(hunks) == 1
    hunk = hunks[0]

    assert hunk.kind == "modified-logic"
    assert "require(msg.sender == owner" in hunk.snippet
    score, tags = score_hunk(hunk)
    assert "auth" in tags
    assert score >= _RISK_WEIGHTS["auth"]


# -- #2682: the math tag must not fire on string literals / import paths ------


def test_math_tag_ignores_string_literals_and_import_paths():
    # ``[-+*/%]`` over raw text tagged the ``/`` of an import path and the ``-``
    # inside 'UNI-V2-FORK' as math, giving the two most common cosmetic deltas in
    # a fork 3.0 while a genuine changed check scored 1.0. (#2682)
    imp = 'import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";'
    assert risk_tags(imp) == ()
    assert risk_tags("string public constant symbol = 'UNI-V2-FORK';") == ()
    assert risk_tags("if (shares > maxShares) revert TooMany();") == ()
    # Real arithmetic still tags, including the compound-assignment form.
    assert "math" in risk_tags("totalSupply = totalSupply + value;")
    assert "math" in risk_tags("balanceOf[msg.sender] -= value;")
    assert "math" in risk_tags("unchecked { i = i + 1; }")


def test_genuine_logic_change_outranks_import_path_rewrite():
    # rank_hunks put the import rewrite (3.0, spuriously tagged math) ahead of a
    # changed accounting check, so the review queue opened on a path edit. (#2682)
    imp = ForkHunk(
        file="src/Vault.sol", start_line=3, end_line=3, kind="modified-logic",
        snippet='import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";',
    )
    logic = ForkHunk(
        file="src/Vault.sol", start_line=40, end_line=40, kind="modified-logic",
        snippet="if (shares > maxShares - buffer) revert TooMany();",
    )
    ranked = rank_hunks([imp, logic])
    assert ranked[0].hunk is logic
    # Even against a check with no operator at all, the import no longer wins.
    plain = ForkHunk(
        file="src/Vault.sol", start_line=40, end_line=40, kind="modified-logic",
        snippet="if (shares > maxShares) revert TooMany();",
    )
    assert score_hunk(imp)[0] <= score_hunk(plain)[0]


# -- #2846: a tiny base surface is not evidence of a fork --------------------


_BESPOKE_GOVERNOR = """
pragma solidity ^0.8.20;
contract ProtocolGovernor {
    address public owner;
    address public pendingOwner;
    function transferOwnership(address newOwner) external {}
    function renounceOwnership() external {}
    function acceptOwnership() external {}
    function queue(bytes32 id, uint256 eta) external {}
    function execute(bytes32 id) external {}
}
"""


def test_bespoke_ownership_contract_is_not_an_ownable_fork():
    # OZ's Ownable base has exactly 3 selectors, so _MIN_COVERAGE/_MIN_MATCHED
    # degenerated to "declare owner()/renounceOwnership()/transferOwnership() and
    # you are a fork": a hand-written 2-step governor was attributed to
    # openzeppelin-contracts at confidence 1.0. (#2846)
    sels = extract_selectors(_BESPOKE_GOVERNOR)
    assert match_contract("ProtocolGovernor", sels) is None
    art = run_fork_delta([("src/ProtocolGovernor.sol", _BESPOKE_GOVERNOR)])
    assert art["forks"] == []


def test_small_bases_are_withheld_from_coverage_matching():
    # The registry's own Ownable is below the distinctiveness floor, so no
    # selector-overlap attribution can reach it. (#2846)
    small = [
        (b.key, c.name) for b in load_fork_bases() for c in b.contracts
        if len(c.selectors) < _MIN_BASE_SELECTORS
    ]
    assert ("openzeppelin-contracts@4.9", "Ownable") in small
    for _, contract in small:
        assert all(m.base_contract != contract for m in identify_forks([
            ("src/X.sol", _BESPOKE_GOVERNOR),
        ]))


# -- #2849 / #3056: compiler-generated getter signatures ---------------------


_NAMED_MAPPING_SRC = """
pragma solidity ^0.8.20;
contract Token {
    mapping(address owner => uint256 balance) public balanceOf;
    mapping(address owner => mapping(address spender => uint256 amount)) public allowance;
    function transfer(address to, uint256 amount) external returns (bool) {}
}
"""


def test_named_mapping_keys_yield_the_real_getter_selectors():
    # Solidity >= 0.8.18 lets a mapping key be named; the name was left in the
    # derived signature ("balanceOf(address owner)"), so the real ERC20 getter
    # selectors were missing from the target set and a genuine fork's coverage
    # sank below the floor. (#2849)
    assert _public_var_signatures(_NAMED_MAPPING_SRC) == [
        "balanceOf(address)", "allowance(address,address)",
    ]
    sels = extract_selectors(_NAMED_MAPPING_SRC)
    assert function_selector("balanceOf(address)") in sels
    assert function_selector("allowance(address,address)") in sels


def test_array_getters_take_one_index_per_dimension():
    # ``uint256[][] public grid`` produced no selector at all (the type group
    # allowed a single array suffix) and ``mapping(K => V[]) public`` dropped the
    # trailing index, both shrinking the target selector set. (#3056)
    src = "contract C { uint256[][] public grid; mapping(address => uint256[]) public lists; }"
    sigs = _public_var_signatures(src)
    assert "grid(uint256,uint256)" in sigs
    assert "lists(address,uint256)" in sigs
    assert "lists(address)" not in sigs


# -- #2851 / #2854: comments are not code -----------------------------------


_COMMENTED_SIGNATURES_SRC = """
pragma solidity ^0.8.20;
/**
 * This contract intentionally does NOT implement Ownable. We removed:
 * function owner() external view returns (address);
 * function renounceOwnership() external;
 */
contract Counter {
    // function transferOwnership(address newOwner) external {}
    function increment() external {}
}
"""


def test_commented_out_signatures_do_not_contribute_selectors():
    # Signatures written in a NatSpec block or on a commented-out line are not
    # part of the ABI, but they were added to the target's selector set — enough
    # to report a Counter that says it is *not* Ownable as a confidence-1.0 fork
    # of Ownable, and to hide a base function a real fork commented out. (#2851)
    sels = extract_selectors(_COMMENTED_SIGNATURES_SRC)
    assert function_selector("increment()") in sels
    assert function_selector("owner()") not in sels
    assert function_selector("renounceOwnership()") not in sels
    assert function_selector("transferOwnership(address)") not in sels


def test_contract_name_ignores_natspec_prose():
    # _DECL_RE matched the word "contract" inside NatSpec prose, so the fork
    # entry's `contract` field — the first column of the rendered "Identified
    # Forks" table — became the English word that followed it. (#2854)
    src = (
        "/// @notice This contract implements a rebasing ERC20.\n"
        "contract MyToken {\n"
        "    function f() external {}\n"
        "}\n"
    )
    assert _contract_name(src, "fallback") == "MyToken"


# -- #2857: an exact tie between two bases is ambiguity, not a ranking -------


_SOLMATE_VAULT_FORK = """
pragma solidity >=0.8.0;
contract MyVault {
    function asset() external view returns (address) {}
    function totalAssets() external view returns (uint256) {}
    function convertToShares(uint256 a) external view returns (uint256) {}
    function convertToAssets(uint256 a) external view returns (uint256) {}
    function previewDeposit(uint256 a) external view returns (uint256) {}
    function previewMint(uint256 s) external view returns (uint256) {}
    function previewWithdraw(uint256 a) external view returns (uint256) {}
    function previewRedeem(uint256 s) external view returns (uint256) {}
    function deposit(uint256 a, address r) external returns (uint256) {}
    function mint(uint256 s, address r) external returns (uint256) {}
    function withdraw(uint256 a, address r, address o) external returns (uint256) {}
    function redeem(uint256 s, address r, address o) external returns (uint256) {}
    function maxDeposit(address r) external view returns (uint256) {}
    function maxMint(address r) external view returns (uint256) {}
    function maxWithdraw(address o) external view returns (uint256) {}
    function maxRedeem(address o) external view returns (uint256) {}
}
"""


def test_tied_bases_are_reported_as_alternatives():
    # OZ and solmate ERC4626 carry the same 16 selectors, and the strict ``>``
    # tie-break silently kept the alphabetically-first base: every ERC4626 fork
    # was attributed to OpenZeppelin (whose rounding and virtual-totalAssets
    # differ from solmate's) and the solmate entry was dead data. (#2857)
    m = match_contract("MyVault", extract_selectors(_SOLMATE_VAULT_FORK))
    assert m is not None
    tied = {f"{m.fork_base}@{m.version}/{m.base_contract}", *m.alternatives}
    assert tied == {"openzeppelin-contracts@4.9/ERC4626", "solmate@6/ERC4626"}
    assert m.to_dict()["alternativeBases"] == list(m.alternatives)


def test_unambiguous_match_has_no_alternatives():
    from tests.test_fork_delta_baseid import PAIR_FORK

    m = match_contract("CustomPair", extract_selectors(PAIR_FORK))
    assert m is not None and m.alternatives == ()


# -- #2860: an interface restates a surface, it does not fork an implementation


_IERC4626 = _SOLMATE_VAULT_FORK.replace(
    "contract MyVault {", "interface IERC4626 {",
).replace(") {}", ");")


def test_interface_file_is_not_reported_as_a_fork():
    # A bare interface declares a base's full external surface, so it matched at
    # coverage 1.0: every file under src/interfaces/ became a bogus "fork" row,
    # diluting the real identifications. (#2860)
    assert declares_implementation(_IERC4626) is False
    assert declares_implementation(_SOLMATE_VAULT_FORK) is True

    art = run_fork_delta([("src/interfaces/IERC4626.sol", _IERC4626)])
    assert art["forks"] == []
    assert art["reviewOrder"] == []
    assert art["upstreams"] == {}
    # An interface never reaches the matcher, so nothing was compared at all —
    # a different statement from "compared and found no match". (#3311)
    assert art["candidatesConsidered"] == 0
    assert "no file was eligible to match" in art["coverageLimitation"]
    assert identify_forks([("src/interfaces/IERC4626.sol", _IERC4626)]) == []
    # The implementation next to it is still identified.
    assert run_fork_delta([("src/MyVault.sol", _SOLMATE_VAULT_FORK)])["forks"]


# -- #3054: the module's value objects stay frozen + slotted ------------------


@pytest.mark.parametrize(
    "cls", [ForkBaseContract, ForkBase, ForkMatch, ForkHunk, ScoredHunk],
    ids=lambda c: c.__name__,
)
def test_fork_delta_value_objects_are_frozen_and_slotted(cls):
    # All five are construct-then-read records, so AGENTS.md requires
    # ``@dataclass(frozen=True, slots=True)``; they shipped without slots and
    # were registered in no guard, allocating a __dict__ per hunk. (#3054)
    assert cls.__dataclass_params__.frozen, f"{cls.__name__} must be frozen"
    assert "__slots__" in vars(cls), f"{cls.__name__} must use slots=True"


# -- #3060: a removal at end-of-file must anchor inside the fork file ---------


def test_end_of_file_removal_is_anchored_to_a_real_fork_line():
    # A deletion that runs to end-of-file has no "line that now follows", so the
    # hunk was anchored at j1 + 1 — one past the last fork line. A fork that
    # drops a base's trailing functions (a real "removed surface" delta) then
    # emitted a locator an editor/CI annotation jumps nowhere to. (#3060)
    fork = "a\nb\n"
    hunks = diff_sources("a\nb\nc\nd\n", fork, "f.sol")

    removed = [h for h in hunks if h.kind == "removed"]
    assert len(removed) == 1
    hunk = removed[0]

    fork_lines = len(fork.splitlines())
    assert hunk.start_line <= fork_lines and hunk.end_line <= fork_lines
    assert hunk.start_line == hunk.end_line == 2
    assert review_order(rank_hunks([hunk])) == ["f.sol:2-2"]


def test_removal_of_the_whole_file_still_anchors_at_line_one():
    # Degenerate end-of-file removal: an empty fork side has no line at all, so
    # the clamp must not produce line 0 (or a negative). (#3060)
    hunks = diff_sources("a\nb\n", "", "f.sol")
    assert [(h.kind, h.start_line, h.end_line) for h in hunks] == [("removed", 1, 1)]


# -- #3059: the exact-source-hash fast path must actually be reachable -------


def test_vendored_base_carries_the_hash_of_its_snapshot():
    # Every shipped descriptor spells ``sourceHash: ""``, so match_contract's
    # documented "an exact normalised-source-hash match wins outright" branch
    # could never fire — while every source file was hashed to feed it. The
    # hash is now derived from the vendored snapshot at load time. (#3059)
    uni = fork_base_index()["uniswap-v2-core@1.0.0"]
    erc20 = next(c for c in uni.contracts if c.name == "UniswapV2ERC20")
    snapshot = base_source("uniswap-v2-core", "1.0.0", "UniswapV2ERC20")
    assert snapshot is not None
    assert erc20.source_hash == source_hash(snapshot) != ""


def test_exact_source_hash_wins_without_any_selector_coverage():
    # The fast path is what makes an unmodified copy an outright confidence-1.0
    # identification rather than a coverage score that a coincidental tie can
    # beat. Passing no selectors isolates it: before the base carried a hash
    # this returned None. (#3059)
    snapshot = base_source("uniswap-v2-core", "1.0.0", "UniswapV2ERC20")
    m = match_contract("Token", (), source_hash(snapshot))
    assert m is not None
    assert (m.fork_base, m.version, m.base_contract) == (
        "uniswap-v2-core", "1.0.0", "UniswapV2ERC20",
    )
    assert m.confidence == 1.0 and m.alternatives == ()


def test_unmodified_copy_is_identified_by_hash_not_coverage():
    # End to end: a byte-for-byte copy of the vendored base is identified at
    # confidence 1.0 with no ambiguity and no hunks. (#3059)
    snapshot = base_source("uniswap-v2-core", "1.0.0", "UniswapV2ERC20")
    art = run_fork_delta([("src/Token.sol", snapshot)])
    entry = art["forks"][0]
    assert entry["confidence"] == 1.0
    assert entry["alternativeBases"] == []
    assert entry["changedHunks"] == [] and art["reviewOrder"] == []


def test_files_are_not_hashed_when_no_base_can_be_hash_matched(monkeypatch):
    # The other half of the same defect: hashing every .sol file is only worth
    # paying for when some base carries a hash to compare against. (#3059)
    import audit_core.phases.p1_fingerprinting.fork_delta as fd

    hashless = tuple(
        replace(b, contracts=tuple(replace(c, source_hash="") for c in b.contracts))
        for b in load_fork_bases()
    )
    monkeypatch.setattr(fd, "load_fork_bases", lambda: hashless)
    monkeypatch.setattr(
        fd, "source_hash", lambda _t: pytest.fail("hashed with no hashable base"),
    )
    assert fd._target_hash("contract A { function f() public {} }") == ""


# -- #3244: gather_sources must degrade, not raise, on a relative_to failure --


def test_gather_sources_survives_a_relative_to_failure(tmp_path, monkeypatch):
    # The ValueError fallback recomputed ``p.relative_to(repo)`` four lines
    # later under a handler that catches only OSError, so the very failure it
    # defends against escaped and aborted gather_sources — the shared source
    # enumerator for the later phases — instead of degrading. (#3244)
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "A.sol").write_text("contract A { function f() public {} }\n")

    real_relative_to = Path.relative_to

    def refusing(self, *other, **kwargs):
        if self.suffix == ".sol":
            raise ValueError(f"{self} is not in the subpath of {other}")
        return real_relative_to(self, *other, **kwargs)

    monkeypatch.setattr(Path, "relative_to", refusing)

    out = gather_sources(repo)
    assert len(out) == 1
    path, text = out[0]
    assert path.endswith("A.sol")
    assert text == "contract A { function f() public {} }\n"


# ── "base identified, diff unavailable" is not "no changes" (#3503) ────────

_OZ_ERC20_FORK = """\
pragma solidity ^0.8.0;

contract PErc20 {
    function name() public view returns (string memory) {}
    function symbol() public view returns (string memory) {}
    function decimals() public view returns (uint8) {}
    function totalSupply() public view returns (uint256) {}
    function balanceOf(address a) public view returns (uint256) {}
    function transfer(address t, uint256 v) public returns (bool) {}
    function allowance(address o, address s) public view returns (uint256) {}
    function approve(address s, uint256 v) public returns (bool) {}
    function transferFrom(address f, address t, uint256 v) public returns (bool) {}
    function increaseAllowance(address s, uint256 v) public returns (bool) {}
    function decreaseAllowance(address s, uint256 v) public returns (bool) {}
}
"""


class TestAnUndiffedForkDoesNotReadAsUnchanged:
    """`changedHunks: []` beside `confidence: 1.0` renders "this fork has no
    changes". The truthful statement is "base identified, diff unavailable --
    no upstream snapshot". Those are opposite conclusions. (#3503)"""

    def _run(self):
        from audit_core.phases.p1_fingerprinting.fork_delta import run_fork_delta
        return run_fork_delta([("src/PErc20.sol", _OZ_ERC20_FORK)])

    def test_the_base_is_still_identified(self):
        result = self._run()
        assert result["forks"], "identification must still succeed"
        assert result["forks"][0]["forkBase"] == "openzeppelin-contracts"

    def test_no_empty_hunk_list_is_written(self):
        fork = self._run()["forks"][0]
        assert fork["snapshotAvailable"] is False
        assert "changedHunks" not in fork, (
            "an empty list beside a high confidence reads as 'verified identical'"
        )

    def test_it_carries_a_skipped_reason_naming_the_cause(self):
        fork = self._run()["forks"][0]
        assert fork["skippedReason"]
        assert "no upstream snapshot" in fork["skippedReason"]
        assert "NOT 'no changes'" in fork["skippedReason"]

    def test_the_empty_review_queue_is_explained(self):
        result = self._run()
        assert result["reviewOrder"] == []
        assert "not compared" in result["coverageLimitation"]

    def test_the_tag_actually_diffed_against_is_recorded(self):
        fork = self._run()["forks"][0]
        assert fork["diffedAgainstTag"] == "openzeppelin-contracts@4.9"


class TestTheBaseVersionIsWeighedAgainstTheEngagement:
    """Diffing a September-2021 contest against OpenZeppelin 4.9 attributes two
    years of unrelated upstream evolution to the fork author. (#3503)"""

    def _run(self, date):
        from audit_core.phases.p1_fingerprinting.fork_delta import run_fork_delta
        return run_fork_delta(
            [("src/PErc20.sol", _OZ_ERC20_FORK)], engagement_date=date)

    def test_a_base_postdating_the_engagement_is_flagged(self):
        fork = self._run("2021-09-01")["forks"][0]
        assert "postdates the engagement" in fork["versionCaveat"]
        assert "4.9" in fork["versionCaveat"]

    def test_a_contemporaneous_engagement_is_not_flagged(self):
        assert "versionCaveat" not in self._run("2024-01-01")["forks"][0]

    def test_no_engagement_date_makes_no_claim(self):
        assert "versionCaveat" not in self._run("")["forks"][0]

    def test_a_garbled_date_is_not_an_error(self):
        assert "versionCaveat" not in self._run("last tuesday")["forks"][0]


class TestPermitTokensAreIdentifiable:
    """`Erc2612` matched nothing because the registry had no ERC20Permit entry,
    so the fork carrying the highest-value defect on that target was never
    considered. (ECDSA and EIP712 are internal-only libraries, which expose no
    selector, so selector matching structurally cannot reach them.) (#3503)"""

    def test_a_permit_token_matches_erc20permit(self):
        from audit_core.phases.p1_fingerprinting.fork_delta import (
            extract_selectors,
            match_contract,
        )
        src = _OZ_ERC20_FORK.replace(
            "contract PErc20 {",
            "contract Erc2612 {\n"
            "    function permit(address o, address s, uint256 v, uint256 d,"
            " uint8 vv, bytes32 r, bytes32 ss) public {}\n"
            "    function nonces(address o) public view returns (uint256) {}\n"
            "    function DOMAIN_SEPARATOR() public view returns (bytes32) {}\n",
        )
        match = match_contract("Erc2612", extract_selectors(src))
        assert match is not None
        assert match.base_contract == "ERC20Permit"
