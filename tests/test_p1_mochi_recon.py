"""p1: nine ways the recon phase answered confidently and wrongly.

All nine were found on one target — Web3Bugs 042 (Code4rena Mochi, Oct 2021), a
three-project Hardhat monorepo with a beacon-proxy upgrade model, `node_modules`
absent, and a Foundry harness at the root whose populated `out/` holds an
artifact for everything compiled.

The shape they share is the expensive one: not silence, but a confident wrong
answer. `missingAuthFunctions: []`, `testCount: 1`, `findingCount: 0`,
`unresolved: 0`, `bugFamilies: []` and two byte-identical coverage digests all
read as measurements. Each is really "we never looked", and the reader's next
action after any of them is to stop looking.
"""

from __future__ import annotations

import json

from audit_core.mcp_server import _digest
from audit_core.phases.p1_fingerprinting.control_plane_scan import (
    evm_missing_auth_functions,
)
from audit_core.phases.p1_fingerprinting.dependency_scan import (
    bug_families_for_npm,
)
from audit_core.phases.p1_fingerprinting.erc_compliance import (
    detect_standards,
    implements_standard,
)
from audit_core.phases.p1_fingerprinting.fork_delta import self_declared_upstreams
from audit_core.phases.p1_fingerprinting.similarity_fingerprint import (
    _compare_to_registry,
    is_vendored_artefact,
)
from audit_core.phases.p1_fingerprinting.storage_slot_map import build_slot_map
from audit_core.phases.p1_fingerprinting.test_scan import _find_test_files
from audit_core.phases.p1_fingerprinting.value_flow_completeness import (
    constant_oob_writes,
)

# ── #3558 — 426 of 464 pairs were one degenerate score ──────────────────


class TestCloneRegistry:

    def test_a_vendored_artefact_is_not_first_party(self):
        """`_find_solidity_sources` refuses to walk `lib/` (#2879); the artefact
        layer never got the same treatment, so `out/` — which holds an artifact
        for EVERYTHING compiled — put forge-std and OpenZeppelin into the clone
        registry as first-party contracts."""
        for path in ("lib/forge-std/src/console.sol",
                     "node_modules/@openzeppelin/contracts/utils/Address.sol",
                     "dependencies/solmate/src/tokens/ERC20.sol"):
            assert is_vendored_artefact({"ast": {"absolutePath": path}}), path

    def test_first_party_source_still_enters(self):
        assert not is_vendored_artefact(
            {"ast": {"absolutePath": "src/MochiVault.sol"}})
        assert not is_vendored_artefact(
            {"sourceName": "contracts/MochiVault.sol"})

    def test_an_artefact_that_names_no_source_is_kept(self):
        """Dropping the whole registry on an unrecognised toolchain is the worse
        error — the shape #3109 already guards against."""
        assert not is_vendored_artefact({"deployedBytecode": {"object": "0x60"}})

    def test_a_library_stub_is_not_a_clone(self):
        """An internal-only library's DEPLOYED bytecode is a ~50-byte revert
        stub, and `deployedBytecode` is preferred over `bytecode` — so after
        metadata normalisation every pure library compared equal to every other
        one, clustering 21 unrelated contracts at a flat 0.95."""
        registry = [{"label": "out/Math.sol/Math.json", "contract": "Math",
                     "bytecodeHash": "aaa", "normHash": "stub",
                     "selectors": [], "codeSize": 50, "source": "foundry"}]
        clone, similar = _compare_to_registry("zzz", "stub", [], registry)
        assert clone == ""
        assert similar == []

    def test_real_code_with_a_matching_norm_hash_still_matches(self):
        registry = [{"label": "out/A.sol/A.json", "contract": "A",
                     "bytecodeHash": "aaa", "normHash": "same",
                     "selectors": [], "codeSize": 4000, "source": "foundry"}]
        clone, similar = _compare_to_registry("zzz", "same", [], registry)
        assert clone == "out/A.sol/A.json"
        assert similar[0].matchType == "normalised-bytecode"

    def test_a_contract_is_never_a_clone_of_itself(self):
        """27 of 41 entries were self-pairs: exclusion keyed on the artefact
        PATH, and `_dedupe_registry` folds two entries only when name, normHash
        AND selector set all agree. (#2883)"""
        registry = [
            {"label": "out/Vault.sol/Vault.json", "contract": "Vault",
             "bytecodeHash": "aaa", "normHash": "n1", "selectors": ["11111111"],
             "codeSize": 4000, "source": "foundry"},
            {"label": "artifacts/Vault.sol/Vault.json", "contract": "Vault",
             "bytecodeHash": "aaa", "normHash": "n2", "selectors": ["22222222"],
             "codeSize": 4000, "source": "hardhat"},
        ]
        clone, similar = _compare_to_registry(
            "aaa", "n1", ["11111111"], registry,
            exclude_label="out/Vault.sol/Vault.json")
        assert clone == ""
        assert similar == []

    def test_a_selector_overlap_relation_names_both_sides(self):
        """The overlap branch never touched `cloneOf`, yet emission is gated only
        on `if similar_to` — so the two genuine ~99% Mochi clone pairs
        (`UniswapV2CSSR` ↔ `SushiswapV2CSSR`) were emitted with `cloneOf: ""`,
        buried under 426 false pairs."""
        registry = [{"label": "out/SushiswapV2CSSR.sol/SushiswapV2CSSR.json",
                     "contract": "SushiswapV2CSSR", "bytecodeHash": "bbb",
                     "normHash": "n2", "selectors": ["aa", "bb", "cc"],
                     "codeSize": 4000, "source": "foundry"}]
        clone, similar = _compare_to_registry(
            "aaa", "n1", ["aa", "bb", "cc"], registry)
        assert similar[0].matchType == "selector-overlap"
        assert similar[0].similarity == 1.0
        assert clone == "out/SushiswapV2CSSR.sol/SushiswapV2CSSR.json"


# ── #3559 — the packed slot the upgrade model turns on ──────────────────


_BASE = "contract Base { bool internal _initialized; bool internal _initializing; }"
_DERIVED = ('import "./Base.sol";\n'
            "contract Derived is Base { address public asset; uint256 debt; }")


def _slots(sources):
    out = {}
    for row in build_slot_map(sources).contracts:
        out[row.contract] = row
    return out


class TestStorageSlotMap:

    def test_inherited_state_is_flattened(self):
        rows = _slots([("Base.sol", _BASE), ("Derived.sol", _DERIVED)])
        owners = [a.owner for a in rows["Derived"].accesses]
        assert owners[:3] == ["_initialized", "_initializing", "asset"]

    def test_the_packing_offset_survives(self):
        """`compute_slots` returned it and the caller consumed two of three
        fields, so every consumer saw slot granularity only. On a beacon proxy
        "which variables share slot 0 with the initialization flag" is THE
        upgrade-safety question."""
        rows = _slots([("Base.sol", _BASE), ("Derived.sol", _DERIVED)])
        by_name = {a.owner: a for a in rows["Derived"].accesses}
        assert (by_name["asset"].value, by_name["asset"].offset) == (0, 2)
        assert (by_name["debt"].value, by_name["debt"].offset) == (1, 0)

    def test_the_offset_reaches_the_artifact(self):
        rows = _slots([("Base.sol", _BASE), ("Derived.sol", _DERIVED)])
        d = [a for a in rows["Derived"].to_dict()["accesses"]
             if a["owner"] == "asset"][0]
        assert d["offset"] == 2

    def test_an_unresolvable_base_is_named_not_dropped(self):
        """A shorter list with `unresolved: 0` is worse than a limitation: the
        artifact reads as a complete, fully-resolved layout."""
        rows = _slots([("D.sol", "contract D is Missing { address public a; }")])
        assert rows["D"].unresolvedBases == ("Missing",)
        assert "unresolvedBases" in rows["D"].to_dict()

    def test_a_contract_with_no_bases_is_unchanged(self):
        rows = _slots([("S.sol", "contract S { uint256 a; uint256 b; }")])
        vals = [(a.owner, a.value, a.offset) for a in rows["S"].accesses]
        assert vals == [("a", 0, 0), ("b", 1, 0)]


# ── #3560 — a drain that cannot execute is not a drain ──────────────────


class TestUnreachableDrain:

    def test_the_referral_pool_panics_on_every_call(self):
        """`new address[](2)` then `path[2] = …` is `Panic(0x32)` every time, so
        the pool is a one-way accumulator of every referral fee the protocol
        takes. `sink_no_drain` could not see it: the drain EXISTS in source."""
        src = ("contract P { function drain() external {\n"
               "  address[] memory path = new address[](2);\n"
               "  path[0] = a; path[1] = b; path[2] = c; } }")
        hits = constant_oob_writes(src)
        assert [(n, ln, i) for n, ln, i, _ in hits] == [("path", 2, 2)]

    def test_an_in_bounds_write_is_quiet(self):
        src = ("contract P { function ok() external {\n"
               "  address[] memory path = new address[](3);\n"
               "  path[0] = a; path[1] = b; path[2] = c; } }")
        assert constant_oob_writes(src) == []

    def test_a_runtime_length_is_left_alone(self):
        """Only literal-vs-literal is decidable without analysis."""
        src = ("contract P { function ok(uint256 n) external {\n"
               "  uint256[] memory xs = new uint256[](n); xs[9] = 1; } }")
        assert constant_oob_writes(src) == []

    def test_a_comment_is_not_code(self):
        src = "contract P { /* uint[] memory z = new uint[](1); z[4] = 0; */ }"
        assert constant_oob_writes(src) == []


# ── #3789 — the length belongs to the array in SCOPE, not to the name ───


class TestUnreachableDrainIsScopeAware:
    """Two declarations of one name are ordinary Solidity. Folding lengths into
    a flat name-keyed map merged them into an array that exists nowhere, and on
    DeltaPrime that reported two `severity: high, confidence: high` findings
    against correct code, with a rationale asserting the result was "decidable
    without analysis"."""

    def test_a_later_functions_shorter_array_does_not_shrink_this_one(self):
        """`GmxV2PlusFacet` allocates `new bytes[](4)` and writes `data[3]`. A
        DIFFERENT function 120 lines below allocates `new bytes[](3)` under the
        same name, and last-declaration-wins charged its length to the first
        function's in-bounds write."""
        src = ("contract P {\n"
               "  function first() external {\n"
               "    bytes[] memory data = new bytes[](4);\n"
               "    data[0] = x; data[1] = x; data[2] = x; data[3] = x; }\n"
               "  function second() external {\n"
               "    bytes[] memory data = new bytes[](3);\n"
               "    data[0] = x; data[1] = x; data[2] = x; } }")
        assert constant_oob_writes(src) == []

    def test_sibling_branches_declaring_one_name_are_separate_arrays(self):
        """`SmartLoanViewFacet.getGmTokenBalanceAfterFees` declares `symbols`
        in both arms of an if/else, length 3 and length 2, each written in
        bounds. The flat map took the length from the `else` arm and the max
        index from the `if` arm."""
        src = ("contract P { function f(bool flag) external {\n"
               "  if (flag) {\n"
               "    bytes32[] memory symbols = new bytes32[](3);\n"
               "    symbols[0] = a; symbols[1] = b; symbols[2] = c;\n"
               "  } else {\n"
               "    bytes32[] memory symbols = new bytes32[](2);\n"
               "    symbols[0] = a; symbols[1] = b;\n"
               "  } } }")
        assert constant_oob_writes(src) == []

    def test_a_genuine_out_of_bounds_write_still_fires(self):
        """Scope awareness is not silence. The Mochi shape sits next to both
        false-positive shapes here and must still be the only thing reported."""
        src = ("contract P {\n"
               "  function ok() external {\n"
               "    bytes[] memory data = new bytes[](4);\n"
               "    data[0] = x; data[3] = x; }\n"
               "  function drain() external {\n"
               "    address[] memory path = new address[](2);\n"
               "    path[0] = a; path[1] = b; path[2] = c; } }")
        assert [(n, ln, i) for n, ln, i, _ in
                constant_oob_writes(src)] == [("path", 2, 2)]

    def test_an_inner_block_shadow_does_not_shrink_the_outer_array(self):
        """The shadowed outer array is written AFTER the inner declaration, so
        declaration order alone does not save the flat map here."""
        src = ("contract P { function f(bool flag) external {\n"
               "  uint256[] memory xs = new uint256[](5);\n"
               "  if (flag) { uint256[] memory xs = new uint256[](2);\n"
               "              xs[1] = 1; }\n"
               "  xs[4] = 1; } }")
        assert constant_oob_writes(src) == []

    def test_an_unfoldable_binding_shadows_rather_than_borrows_a_length(self):
        """A parameter has no literal length. It must silence the write, not
        inherit the length of a same-named array declared elsewhere."""
        src = ("contract P {\n"
               "  function alloc() external {\n"
               "    uint256[] memory xs = new uint256[](2); xs[0] = 1; }\n"
               "  function use(uint256[] memory xs) external {\n"
               "    xs[7] = 1; } }")
        assert constant_oob_writes(src) == []


# ── #3561 — an authority-granting function is not a "setter" ────────────


class TestMissingAuth:

    def test_the_mint_authority_path_is_found(self):
        """`deployVault` is permissionless and the address it CREATE2-deploys is
        what `MinterV0.isVault` accepts as USDM mint authority. It is not
        `set*`/`update*`/`change*`, so `unprotected_setters` never had it as a
        candidate."""
        src = ("contract F { mapping(address => bool) public isVault;\n"
               "  function deployVault(address a) external { isVault[a] = true; } }")
        assert evm_missing_auth_functions(src) == ["deployVault"]

    def test_a_caller_named_recipient_is_the_anchor(self):
        src = ("contract V { mapping(address => uint256) public bal;\n"
               "  function vest(address to) external { bal[to] += pool; } }")
        assert evm_missing_auth_functions(src) == ["vest"]

    def test_crediting_msg_sender_is_the_safe_shape(self):
        """'External function that mutates state' would flag every deposit and
        swap in the protocol, which is how a detector earns being ignored."""
        src = ("contract S { mapping(address => uint256) public bal;\n"
               "  function deposit() external payable { bal[msg.sender] += msg.value; } }")
        assert evm_missing_auth_functions(src) == []

    def test_a_guard_of_any_kind_clears_it(self):
        for guard, body in (
            ("external onlyOwner", "isVault[a] = true;"),
            ("external", "require(msg.sender == owner); isVault[a] = true;"),
            ("external", "require(owner == msg.sender); isVault[a] = true;"),
            ("internal", "isVault[a] = true;"),
        ):
            src = f"contract F {{ function grant(address a) {guard} {{ {body} }} }}"
            assert evm_missing_auth_functions(src) == [], guard

    def test_a_view_function_grants_nothing(self):
        src = ("contract F { function peek(address a) external view "
               "returns (bool) { return isVault[a]; } }")
        assert evm_missing_auth_functions(src) == []

    def test_a_vault_exit_is_the_same_shape_as_its_entry(self):
        """The verb list held `mint` but not `redeem`/`withdraw`, so an ERC-4626
        vault that delegates to `super.*` was reported on its deposit side and
        silent on the mirror-image withdraw — the half where allowance and
        ownership confusion lives. Both hand value to a caller-chosen
        `receiver`; the pass must not report one and hide its twin."""
        src = ("contract V {\n"
               "  function deposit(uint256 a, address receiver) public returns (uint256) {\n"
               "    uint256 s = _sharesFor(receiver); super.mint(s, receiver); return s; }\n"
               "  function withdraw(uint256 a, address receiver, address owner)\n"
               "      public returns (uint256) {\n"
               "    uint256 s = balanceOf(owner); return super.redeem(s, receiver, owner); }\n"
               "}")
        assert evm_missing_auth_functions(src) == ["deposit", "withdraw"]

    def test_an_exit_to_msg_sender_stays_the_safe_shape(self):
        """Widening the verb list must not cost the caller-chosen-recipient
        anchor: an exit that can only pay `msg.sender` names no address param."""
        src = ("contract V { function exit(uint256 s) public returns (uint256) {\n"
               "  return super.redeem(s, msg.sender, msg.sender); } }")
        assert evm_missing_auth_functions(src) == []

    def test_burn_from_a_caller_named_owner_is_found(self):
        src = ("contract T { function burnFrom(address account, uint256 amt) public {\n"
               "  _spend(account, amt); _burn(account, amt); } }")
        assert evm_missing_auth_functions(src) == ["burnFrom"]


# ── #3562 — two tools, byte-identical returns ──────────────────────────


class TestTerseDigest:

    def test_a_nested_degradation_survives_the_digest(self):
        """#3468's `degraded` and #3469's `reconciliation` landed on disk and
        never reached the caller: `testCoverage` collapsed to a constant
        `{"keys": 8}`. Terse mode is the DEFAULT here, so the digest is what
        actually gets read."""
        d = _digest({"testCoverage": {
            "zeroCoverage": [], "degraded": "forge coverage failed (exit 1)",
            "source": "forge", "reconciliation": "", "adversarialTestsExist": False,
        }})
        assert d["testCoverage"]["degraded"].startswith("forge coverage failed")
        assert d["testCoverage"]["source"] == "forge"

    def test_measured_and_unmeasured_no_longer_look_alike(self):
        measured = _digest({"testCoverage": {
            "zeroCoverage": [], "degraded": "", "source": "forge"}})
        unmeasured = _digest({"testCoverage": {
            "zeroCoverage": [], "degraded": "forge not found on PATH",
            "source": "forge"}})
        assert json.dumps(measured) != json.dumps(unmeasured)

    def test_the_two_producers_differ(self):
        forge = _digest({"testCoverage": {
            "degraded": "forge coverage failed (exit 1)", "source": "forge"}})
        hardhat = _digest({"testCoverage": {
            "degraded": "hardhat coverage failed (exit 1)", "source": "hardhat"}})
        assert json.dumps(forge) != json.dumps(hardhat)

    def test_an_empty_reason_is_not_promoted(self):
        assert _digest({"cov": {"degraded": "", "x": 1}})["cov"] == {"keys": 2}


# ── #3563 — a monorepo's suite is not at the repo root ─────────────────


class TestTestDiscovery:

    def test_sub_project_tests_are_found(self, tmp_path):
        (tmp_path / "test").mkdir()
        (tmp_path / "test" / "Smoke.t.sol").write_text(
            "contract S { function testSmoke() public {} }")
        d = tmp_path / "projects" / "app" / "test"
        d.mkdir(parents=True)
        (d / "Thing.test.ts").write_text('it("a", () => {})\n')
        from audit_core.phases.p1_fingerprinting.test_scan import _find_js_test_files
        assert len(_find_test_files(tmp_path)) == 1
        assert len(_find_js_test_files(tmp_path)) == 1

    def test_a_vendored_solidity_test_is_pruned(self, tmp_path):
        """The JS path already pruned; the Solidity path did not, so a submodule
        under `test/` inflated `testCount`, `adversarialTestsExist` and
        `categoriesTested`."""
        d = tmp_path / "test" / "lib" / "forge-std" / "test"
        d.mkdir(parents=True)
        (d / "Vendored.t.sol").write_text("contract V { function testX() public {} }")
        (tmp_path / "test" / "Mine.t.sol").write_text(
            "contract M { function testY() public {} }")
        found = [p.name for p in _find_test_files(tmp_path)]
        assert found == ["Mine.t.sol"]

    def test_node_modules_is_never_descended(self, tmp_path):
        d = tmp_path / "node_modules" / "pkg" / "test"
        d.mkdir(parents=True)
        (d / "Dep.t.sol").write_text("contract D { function testZ() public {} }")
        assert _find_test_files(tmp_path) == []


# ── #3564 — a dependency with no version cannot be checked ─────────────


class TestDependencyVersions:

    def test_the_npm_name_reaches_the_bug_family_registry(self):
        """`_DEP_DEFS` names are DISPLAY names, and the lookup is exact equality,
        so no npm package name could ever match one — `bugFamilies` was
        structurally always `[]`, and version was never the cause."""
        families = bug_families_for_npm("@openzeppelin/contracts")
        assert families
        assert len(set(families)) == len(families)

    def test_an_unknown_package_invents_nothing(self):
        assert bug_families_for_npm("left-pad") == []

    def test_both_versions_reach_the_artifact(self, tmp_path):
        from audit_core.phases.p1_fingerprinting.dependency_scan import (
            _build_dependencies,
        )
        deps = _build_dependencies(
            [],
            [{"name": "@openzeppelin/contracts", "type": "npm", "version": "^4.2.0"}],
            {"@openzeppelin/contracts": "4.9.6"},
        )
        assert deps[0].declaredRange == "^4.2.0"
        assert deps[0].resolved == "4.9.6"
        assert deps[0].bugFamilies, "the delta is the whole point of the tool"


# ── #3565 — the tree named its own upstream ────────────────────────────


class TestSelfDeclaredUpstreams:

    def test_a_provenance_comment_is_read(self):
        """`_code_only` blanks comments before anything runs, so the one place
        the answer was written down is the one place the module could not look.
        On Mochi the highest-priority lead was a sponsor-admitted divergence
        from a forked upstream whose URL sat in a comment in the tree."""
        src = ("// fetched from https://github.com/Uniswap/uniswap-v2-periphery"
               "/blob/master/contracts/libraries/UniswapV2Library.sol\n"
               "library UniswapV2Library {}")
        found = self_declared_upstreams([("UniswapV2Library.sol", src)])
        assert [d["repo"] for d in found] == ["Uniswap/uniswap-v2-periphery"]
        assert found[0]["declaredIn"] == ["UniswapV2Library.sol"]

    def test_a_raw_githubusercontent_url_counts(self):
        found = self_declared_upstreams([
            ("UQ112x112.sol",
             "// https://raw.githubusercontent.com/Keydonix/uniswap-oracle/master/x.sol")])
        assert [d["repo"] for d in found] == ["Keydonix/uniswap-oracle"]

    def test_the_readme_counts_too(self):
        found = self_declared_upstreams([
            ("README.md", "Forked from https://github.com/Keydonix/uniswap-oracle")])
        assert [d["repo"] for d in found] == ["Keydonix/uniswap-oracle"]

    def test_the_toolchain_is_not_an_upstream(self):
        assert self_declared_upstreams([
            ("x.sol", "// see https://github.com/foundry-rs/forge-std")]) == []

    def test_one_entry_per_repo_across_files(self):
        url = "https://github.com/Keydonix/uniswap-oracle"
        found = self_declared_upstreams([("a.sol", url), ("b.sol", url)])
        assert len(found) == 1
        assert found[0]["declaredIn"] == ["a.sol", "b.sol"]


# ── #3566 — a caller of a standard is not an implementer ───────────────


class TestErcCompliance:

    def test_a_marketplace_is_not_an_nft(self):
        """`ownerOf` + `safeTransferFrom` are two identifier hits, so a
        liquidator that merely CALLS an NFT collected ERC-721 compliance
        findings for functions it never claimed to implement."""
        src = ("contract DutchAuctionLiquidator {\n"
               "  function bid(uint256 id) external {\n"
               "    address o = nft.ownerOf(id);\n"
               "    nft.safeTransferFrom(o, msg.sender, id); } }")
        assert not implements_standard("ERC-721", src)

    def test_a_real_nft_still_is(self):
        assert implements_standard(
            "ERC-721", "contract N is ERC721Enumerable { }")
        assert implements_standard(
            "ERC-721",
            "contract N { function ownerOf(uint256 id) public view returns "
            "(address) {} }")

    def test_an_erc20_declared_as_public_state_is_an_implementation(self):
        """`uint256 public totalSupply` IS the declaration, via its auto-getter."""
        assert implements_standard(
            "ERC-20",
            "contract T { uint256 public totalSupply;"
            " mapping(address => uint256) public balanceOf; }")

    def test_a_natspec_mention_is_not_a_standard(self):
        """The candidate trigger ran over RAW text, so any file naming ERC721 in
        a doc block qualified."""
        src = ("/// @notice pays out like an ERC721 would; see ownerOf and\n"
               "/// safeTransferFrom in the spec\ncontract Payout { }")
        assert "ERC-721" not in detect_standards(src)

    def test_an_inheriting_contract_is_not_medium_severity(self):
        """`status` softened to `warning` for an inheriting contract while
        `severity` kept keying off `has_supports` alone."""
        from audit_core.phases.p1_fingerprinting.erc_compliance import (
            _check_erc721_conformance,
        )
        checks = _check_erc721_conformance("contract N is ERC721Enumerable { }", "N")
        e165 = [c for c in checks if c.checkId == "ERC721-ERC165-01"]
        assert e165 and e165[0].status == "warning"
        assert e165[0].severity == ""


class TestFingerprintCoverage:

    def test_an_unstamped_run_is_distinguishable_from_a_covered_one(self):
        """`{}` legitimately meant "all five produced output" and ALSO "the
        stamp never ran" — which is what any caller bypassing the CLI/MCP
        wrapper layer produced."""
        from audit_core.phases.p1_fingerprinting.metadata_fingerprint import (
            record_fingerprint_coverage,
        )
        never_stamped: dict = {}
        assert never_stamped.get("fingerprintCoverage", {}) == {}

        fp: dict = {}
        record_fingerprint_coverage(fp, "abiFingerprints", [object()], {})
        assert fp["fingerprintCoverage"] != {}
        assert fp["fingerprintCoverage"]["stamped"] == ["abiFingerprints"]
