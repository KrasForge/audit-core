"""Tests for the taxonomy → invariant/harness derivation engine (#1986)."""

from __future__ import annotations

from pathlib import Path

from audit_core.phases.p5_dynamic_analysis.invariant_derivation import (
    extract_facts,
    run_invariant_derivation,
)
from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    Invariant,
    _augment_with_derivation,
)
from audit_core.render import render

VAULT = """
pragma solidity ^0.8.20;
contract Vault is ERC4626 {
    function convertToAssets(uint256 s) public view returns (uint256) {}
    function convertToShares(uint256 a) public view returns (uint256) {}
    function totalAssets() public view returns (uint256) {}
    function totalSupply() public view returns (uint256) {}
    function balanceOf(address a) public view returns (uint256) {}
    function deposit(uint256 a) external {}
}
"""

VAULT_WITH_VIRTUAL_SHARES = VAULT.replace(
    "function deposit(uint256 a) external {}",
    "uint8 private _decimalsOffset = 6;\n    function deposit(uint256 a) external {}",
)

AMM = """
pragma solidity ^0.8.20;
contract Pair {
    function reserve0() public view returns (uint112) {}
    function reserve1() public view returns (uint112) {}
    function kLast() public view returns (uint256) {}
    function swap(uint256 a) external {}
}
"""

PLAIN = """
pragma solidity ^0.8.20;
contract Counter { uint256 public n; function inc() external { n++; } }
"""

CROSS_CHAIN = """
pragma solidity ^0.8.20;
contract Bridge {
    function _lzReceive(bytes calldata payload) internal {}
    function send(uint256 amount) external {}
}
"""

ORACLE = """
pragma solidity ^0.8.20;
interface AggregatorV3Interface { function latestRoundData() external view returns (uint256); }
contract Lender {
    AggregatorV3Interface feed;
    function price() external view returns (uint256) { return feed.latestRoundData(); }
    function borrow(uint256 a) external {}
}
"""


def _ids(res, contract: str | None = None) -> set[str]:
    return {
        i.id for i in res.candidateInvariants
        if contract is None or i.contract == contract
    }


def test_vault_derives_solvency_and_inflation() -> None:
    res = run_invariant_derivation(
        Path("."), [("src/Vault.sol", VAULT)],
        value_flow={"tokenSurface": {"feeOnTransfer": True}},
    )
    assert res.status == "run"
    ids = _ids(res, "Vault")
    # ERC-4626 vault accounting invariants (machine-checkable) fire.
    assert "erc4626_share_solvency" in ids
    assert "erc4626_no_free_value" in ids
    assert "erc20_balance_within_supply" in ids
    # First-depositor inflation candidate (negation-as-failure: no virtual shares).
    assert "vault_inflation_first_depositor" in ids
    # Fee-on-transfer share-price candidate (needs the value-flow signal).
    assert "share_price_monotone" in ids


def test_machine_checkable_candidates_carry_a_compiling_expression() -> None:
    res = run_invariant_derivation(Path("."), [("src/Vault.sol", VAULT)])
    solvency = next(i for i in res.candidateInvariants if i.id == "erc4626_share_solvency")
    assert solvency.machineCheckable is True
    assert solvency.expression == (
        "target.convertToAssets(target.totalSupply()) <= target.totalAssets()")
    # It records the preconditions that fired (why-provenance).
    assert "is_erc4626(\"Vault\")" in solvency.preconditions
    assert any("convertToAssets" in p for p in solvency.preconditions)


def test_candidates_are_ranked_by_severity_desc() -> None:
    res = run_invariant_derivation(Path("."), [("src/Vault.sol", VAULT)])
    sevs = [i.severity for i in res.candidateInvariants]
    assert sevs == sorted(sevs, reverse=True)
    assert res.candidateInvariants[0].severity == 9


def test_virtual_shares_suppresses_inflation_candidate() -> None:
    res = run_invariant_derivation(
        Path("."), [("src/Vault.sol", VAULT_WITH_VIRTUAL_SHARES)])
    assert "vault_inflation_first_depositor" not in _ids(res, "Vault")
    # The solvency invariant still fires — only the negation-gated one is suppressed.
    assert "erc4626_share_solvency" in _ids(res, "Vault")


def test_amm_derives_constant_product() -> None:
    res = run_invariant_derivation(Path("."), [("src/Pair.sol", AMM)])
    inv = next(i for i in res.candidateInvariants if i.id == "amm_constant_product")
    assert inv.machineCheckable is True
    assert inv.expression == "target.reserve0() * target.reserve1() >= target.kLast()"


def test_plain_contract_yields_no_target() -> None:
    res = run_invariant_derivation(Path("."), [("src/Counter.sol", PLAIN)])
    assert res.status == "no-target"
    assert res.candidateInvariants == []


def test_cross_chain_derives_conservation_and_relay_harness() -> None:
    res = run_invariant_derivation(Path("."), [("src/Bridge.sol", CROSS_CHAIN)])
    assert "cross_chain_value_conservation" in _ids(res, "Bridge")
    skeletons = {h.skeleton for h in res.candidateHarnesses if h.contract == "Bridge"}
    assert "two-instance-relay" in skeletons


def test_oracle_consumer_derives_price_bounds() -> None:
    res = run_invariant_derivation(Path("."), [("src/Lender.sol", ORACLE)])
    assert "oracle_price_bounds" in _ids(res, "Lender")


def test_test_and_mock_files_are_skipped() -> None:
    res = run_invariant_derivation(
        Path("."),
        [("test/Vault.t.sol", VAULT), ("src/mocks/MockVault.sol", VAULT)],
    )
    assert res.status == "no-target"


def test_fact_sources_recorded() -> None:
    res = run_invariant_derivation(
        Path("."), [("src/Vault.sol", VAULT)],
        fingerprint={"upgradeModel": "uups"},
        value_flow={"tokenSurface": {"feeOnTransfer": False}},
    )
    assert res.factSources == ["source", "fingerprint", "value-flow"]


def test_gen_invariants_folds_derived_expression_for_target_only() -> None:
    derivation = {
        "candidateInvariants": [
            {"id": "erc4626_share_solvency", "contract": "Vault",
             "machineCheckable": True, "expression": "target.x() <= target.y()",
             "description": "solvency"},
            {"id": "amm_constant_product", "contract": "OtherPair",
             "machineCheckable": True, "expression": "target.a() >= target.b()",
             "description": "cp"},
            {"id": "share_price_monotone", "contract": "Vault",
             "machineCheckable": False, "expression": "", "description": "descriptive"},
        ],
    }
    merged = _augment_with_derivation([], derivation, "Vault")
    ids = {i.id for i in merged}
    # Machine-checkable candidate for the target contract is folded in.
    assert "erc4626_share_solvency" in ids
    # A candidate for another contract is not.
    assert "amm_constant_product" not in ids
    # A descriptive (non-machine-checkable) candidate is not folded as an assertion.
    assert "share_price_monotone" not in ids


def test_gen_invariants_derivation_dedupes_existing_expression() -> None:
    existing = [Invariant("lib_solvency", "target.x() <= target.y()", "from library")]
    derivation = {
        "candidateInvariants": [
            {"id": "erc4626_share_solvency", "contract": "Vault",
             "machineCheckable": True, "expression": "target.x() <= target.y()",
             "description": "solvency"},
        ],
    }
    merged = _augment_with_derivation(existing, derivation, "Vault")
    # Same expression already present → not duplicated.
    assert len(merged) == 1


def test_renderer_produces_markdown() -> None:
    res = run_invariant_derivation(Path("."), [("src/Vault.sol", VAULT)])
    md = render("invariant-derivation.json", res.to_dict())
    assert "Invariant / Harness Derivation" in md
    assert "Candidate invariants" in md
    assert "erc4626_share_solvency" in md


def test_mcp_tool_and_cli_subcommand_registered() -> None:
    from audit_core.cli import _subparser_action, build_parser
    from audit_core.mcp_server import mcp

    assert "derive_invariants" in mcp._tool_manager._tools
    sub = _subparser_action(build_parser(include_packs=False))
    assert "derive-invariants" in sub.choices


# ── Phase 5 review: derivation source-map scoping (#2312) ────────────────


def test_mock_source_does_not_shadow_the_real_contract():
    # `extract_facts` skips test/mock/script paths, but `source_by_contract` was
    # built over ALL sources — so `test/mocks/Vault.sol` (the later entry) won
    # the dict and a derived invariant's expression was bound against the MOCK's
    # getters rather than the real target's. (#2312)
    real = (
        "contract Vault is ERC4626 {\n"
        "    function totalAssets() public view returns (uint256) {}\n"
        "    function convertToAssets(uint256 s) public view returns (uint256) {}\n"
        "    function convertToShares(uint256 a) public view returns (uint256) {}\n"
        "    function totalSupply() public view returns (uint256) {}\n"
        "}\n"
    )
    mock = "contract Vault {\n    function nothing() external {}\n}\n"
    res = run_invariant_derivation(
        Path("."), [("src/Vault.sol", real), ("test/mocks/Vault.sol", mock)])
    checkable = [c for c in res.candidateInvariants if c.machineCheckable]
    assert checkable, "the real source must still bind machine-checkable expressions"
    vault = [c for c in checkable if c.contract == "Vault"]
    # The vault getters only the REAL source declares are what got bound.
    assert any("totalAssets" in c.expression or "convert" in c.expression
               for c in vault)
    # Every expression references a getter of the real source; the mock declares
    # only `nothing()`, so nothing may be bound against it. (The `balanceOf` in
    # the ERC20 supply bound comes from the `ERC4626` base, which #3431 made a
    # precondition — it is inherited by the real contract, not taken from the
    # mock.)
    assert not any("nothing" in c.expression for c in vault)


def test_nameless_source_creates_no_empty_key():
    res = run_invariant_derivation(
        Path("."), [("src/notes.sol", "// no contract here\n")])
    assert res.status == "no-target"


# ── absint K1: the sound-analysis seed seam (#3079) ──────────────────────


def test_state_samples_fold_in_as_candidates_citing_their_pass():
    # The F3 relational synthesizer had NO production caller: the docs claimed
    # synthesized invariants seeded `derive_invariants`, but nothing in the
    # pipeline imported it, so a run silently used the syntactic path alone.
    # Samples now fold in as ranked candidates that cite the analysis that
    # produced them. (#3079)
    res = run_invariant_derivation(
        Path("."), [("src/Vault.sol", VAULT)],
        state_samples=[{"totalAssets": 100, "fees": 0},
                       {"totalAssets": 40, "fees": 60}],
    )
    conservation = next(
        i for i in res.candidateInvariants if i.description == "fees + totalAssets == 100")
    assert conservation.preconditions == ['invariant-synthesis("fees + totalAssets == 100")']
    assert conservation.family == "synthesized-conservation"
    # The taxonomy-derived candidates still lead the ranking.
    assert "erc4626_share_solvency" in _ids(res, "Vault")
    assert res.candidateInvariants[0].id == "erc4626_share_solvency"


def test_seeded_candidates_are_never_machine_checkable():
    # A synthesized predicate is over analysis variables, not Solidity — emitting
    # it as machine-checkable would push an uncompilable assertion into the
    # generated suite via `_augment_with_derivation`. (#3079)
    res = run_invariant_derivation(
        Path("."), [("src/Vault.sol", VAULT)],
        state_samples=[{"totalAssets": 100, "fees": 0}, {"totalAssets": 40, "fees": 60}],
    )
    seeded = [i for i in res.candidateInvariants if i.family.startswith("synthesized-")]
    assert seeded
    assert not any(i.machineCheckable or i.expression for i in seeded)
    merged = _augment_with_derivation([], res.to_dict(), "Vault")
    assert not any(i.id.startswith("synthesized_") for i in merged)


def test_external_seed_cites_its_own_pass():
    # A seed handed over by another sound pass keeps that pass's provenance
    # rather than being relabelled as a synthesis result. (#3079)
    res = run_invariant_derivation(
        Path("."), [("src/Vault.sol", VAULT)],
        seeds=[{"invariant": "no message replays", "kind": "temporal",
                "source": "model-check"}],
    )
    seeded = next(i for i in res.candidateInvariants if i.family == "synthesized-temporal")
    assert seeded.preconditions == ['model-check("no message replays")']
    assert "model-check" in res.factSources


def test_seeds_survive_when_no_protocol_type_matches():
    # The syntactic classifier coming up empty must not discard invariants a
    # sound pass already established — that would silently drop a stronger
    # result than anything the ruleset derives. (#3079)
    res = run_invariant_derivation(
        Path("."), [("src/Counter.sol", PLAIN)],
        state_samples=[{"nonce": 0}, {"nonce": 5}],
    )
    assert res.status == "run"
    assert [i.description for i in res.candidateInvariants] == ["nonce >= 0"]
    assert "not taxonomy-derived" in res.notes


def test_synthesis_that_finds_nothing_is_still_recorded():
    # "empty ≠ clean": samples with no shared numeric variable synthesize nothing,
    # and an unrecorded run reads exactly like a run where the synthesizer was
    # never given samples at all. (#3079)
    res = run_invariant_derivation(
        Path("."), [("src/Vault.sol", VAULT)], state_samples=[{"a": 1}, {"b": 2}])
    assert "invariant-synthesis" in res.factSources
    assert not [i for i in res.candidateInvariants if i.family.startswith("synthesized-")]


def test_seeded_candidates_render():
    res = run_invariant_derivation(
        Path("."), [("src/Vault.sol", VAULT)],
        state_samples=[{"totalAssets": 100, "fees": 0}, {"totalAssets": 40, "fees": 60}],
    )
    md = render("invariant-derivation.json", res.to_dict())
    assert "fees + totalAssets == 100" in md
    assert 'invariant-synthesis("fees + totalAssets == 100")' in md


def test_absint_layer_has_no_orphan_module():
    # `logic/absint/` shipped as a library: engine.py, sign.py and
    # invariant_synth.py were importable only from their own tests, so the
    # semantics-layer docs described a pipeline integration that did not exist.
    # Guard the whole layer by real (AST-parsed) imports, so a docstring
    # cross-reference cannot keep an orphan looking wired. (#3079)
    import ast

    root = Path(__file__).resolve().parents[1]
    absint = root / "src" / "audit_core" / "logic" / "absint"
    modules = sorted(p.stem for p in absint.glob("*.py") if p.stem != "__init__")
    assert modules, "the absint layer moved — this guard is pointing at nothing"

    importers: dict[str, list[str]] = {m: [] for m in modules}
    for path in (root / "src").rglob("*.py"):
        text = path.read_text(encoding="utf-8", errors="replace")
        if "absint" not in text:
            continue
        for node in ast.walk(ast.parse(text)):
            imported: set[str] = set()
            if isinstance(node, ast.ImportFrom) and node.module:
                if node.module == "audit_core.logic.absint":
                    imported = {a.name for a in node.names}
                elif node.module.startswith("audit_core.logic.absint."):
                    imported = {node.module.rsplit(".", 1)[1]}
            elif isinstance(node, ast.Import):
                imported = {a.name.rsplit(".", 1)[1] for a in node.names
                            if a.name.startswith("audit_core.logic.absint.")}
            for mod in imported & set(modules):
                if path != absint / f"{mod}.py":
                    importers[mod].append(str(path.relative_to(root)))

    # Domains that have landed but whose wiring half has not. This is an
    # enumerated backlog, not an exemption — mirroring `test_init._TEMPLATE_BACKLOG`
    # — so the guard still fails the moment a NEW orphan appears, while an
    # already-recorded gap stays visible instead of being silently allowlisted.
    #
    # `karr` came off this list in #3268: `invariant_render` now runs the affine
    # domain over the sampled hull to discharge conservation relations that the
    # interval domain cannot represent, and renders the survivors into harness
    # assertions.
    #
    # `monotonicity` came off this list in #3101/#3367: the p3 `monotonicity`
    # tool (`monotonicity_analysis.run_monotonicity`) now builds the
    # `TypedFunction`s per contract and runs the fixpoint over a target's
    # sources, emitting Houdini candidates, p4 leads and p10 monitor seeds.
    _UNWIRED_BACKLOG: set[str] = set()

    orphans = sorted(m for m, users in importers.items() if not users)
    unexpected = sorted(set(orphans) - _UNWIRED_BACKLOG)
    assert unexpected == [], (
        f"logic/absint modules with no non-test importer: {unexpected} — wire them "
        "into the pipeline or the layer is a library, not a member")
    stale = sorted(_UNWIRED_BACKLOG - set(orphans))
    assert stale == [], (
        f"_UNWIRED_BACKLOG lists modules that are now wired: {stale} — remove them")


# ── Houdini-proven seeds become harness assertions (#3268) ─────────────────

_RENDER_SRC = '''\
pragma solidity 0.8.0;
contract V {
    function totalAssets() external view returns (uint256) {}
    function totalDebt() external view returns (uint256) {}
    function unrelated() external view returns (uint256) {}
    function poke(uint256 x) external {}
}
'''
_RENDER_SAMPLES = [
    {"totalAssets": 100, "totalDebt": 10},
    {"totalAssets": 150, "totalDebt": 20},
    {"totalAssets": 120, "totalDebt": 5},
]


def _derive(writes):
    from pathlib import Path
    return run_invariant_derivation(
        Path("."), [("src/V.sol", _RENDER_SRC)],
        state_samples=_RENDER_SAMPLES, writes_by_function=writes,
    ).to_dict()


class TestSeedPromotion:
    """Before this, `_seeded_invariants` hardcoded machineCheckable=False, so no
    amount of analysis could ever produce a harness assertion — the only source
    of a compiling expression was the hand-written template library."""

    def test_no_write_model_promotes_nothing(self):
        """Preserves the previous behaviour exactly: without transitions Houdini
        refuses, so every seed stays descriptive."""
        d = _derive(None)
        assert d["machineCheckableCount"] == 0
        assert all(not i["machineCheckable"] for i in d["candidateInvariants"])

    def test_write_model_promotes_discharged_seeds(self):
        d = _derive({"poke": ["unrelated"]})
        promoted = [i for i in d["candidateInvariants"] if i["machineCheckable"]]
        assert promoted, "no seed was promoted"
        assert any(i["expression"] == "target.totalDebt() <= target.totalAssets()"
                   for i in promoted)

    def test_promoted_seed_carries_the_deploy_contract(self):
        """`_augment_with_derivation` drops any candidate whose contract does not
        match the target, so a promoted seed with an empty contract would be
        built and then silently discarded before reaching the suite."""
        d = _derive({"poke": ["unrelated"]})
        promoted = [i for i in d["candidateInvariants"] if i["machineCheckable"]]
        assert all(i["contract"] == "V" for i in promoted)

    def test_promoted_seed_cites_houdini(self):
        d = _derive({"poke": ["unrelated"]})
        promoted = [i for i in d["candidateInvariants"] if i["machineCheckable"]]
        assert any(any("houdini-proven" in p for p in i["preconditions"])
                   for i in promoted)

    def test_counts_are_not_reported_as_descriptive(self):
        """The seeds-only return path hardcoded descriptiveCount=len(seeded)."""
        d = _derive({"poke": ["unrelated"]})
        assert d["machineCheckableCount"] > 0
        assert d["machineCheckableCount"] + d["descriptiveCount"] == len(
            d["candidateInvariants"])


class TestDerivationTargetsRealContracts:
    """Deriving from the wrong contract poisons everything downstream: the one
    candidate types the harness, and the suite then cannot compile against the
    protocol's own accessors. (#3313)"""

    IFACE = "pragma solidity 0.8.7;\ninterface IERC20Dai {\n" \
            "    function totalSupply() external view returns (uint256);\n" \
            "    function balanceOf(address a) external view returns (uint256);\n}\n"
    REAL = "pragma solidity 0.8.7;\ncontract RCTreasury {\n" \
           "    mapping(address => uint256) public deposits;\n" \
           "    function deposit(uint256 a) external {}\n}\n"

    def test_an_interface_only_file_is_not_a_target(self):
        # It trips is_erc20 on its declarations and has no state to hold an
        # invariant; `_primary_contract` falls back to it when a file has no
        # concrete contract, which made it the sole derivation target.
        _facts, _srcs, contracts = extract_facts(
            [("contracts/interfaces/IERC20Dai.sol", self.IFACE)])
        assert contracts == []

    def test_a_contract_matching_no_shape_is_still_analysed(self):
        # The shape classifier LABELS a contract; using it as an admission
        # filter dropped every contract of any protocol outside the ten known
        # shapes before a single structural fact was extracted.
        _facts, _srcs, contracts = extract_facts(
            [("contracts/RCTreasury.sol", self.REAL)])
        assert contracts == ["RCTreasury"]

    def test_the_real_contract_wins_over_the_interface(self):
        _facts, _srcs, contracts = extract_facts([
            ("contracts/interfaces/IERC20Dai.sol", self.IFACE),
            ("contracts/RCTreasury.sol", self.REAL),
        ])
        assert contracts == ["RCTreasury"]

    def test_mockups_directory_is_skipped(self):
        # `mock|mocks` did not match `mockups/`, so five mock contracts entered
        # the derivation as protocol contracts.
        _facts, _srcs, contracts = extract_facts([
            ("contracts/mockups/DaiMockup.sol",
             "pragma solidity 0.8.7;\ncontract DaiMockup { function f() external {} }"),
        ])
        assert contracts == []

    def test_truffle_migrations_is_skipped(self):
        _facts, _srcs, contracts = extract_facts([
            ("contracts/Migrations.sol",
             "pragma solidity 0.8.7;\ncontract Migrations { uint256 public last; }"),
        ])
        assert contracts == []


# The Kuiper shape (Code4rena 2021-09): an ERC20 share token minted against a
# weighted basket of other ERC20s, denominated by a backing ratio. It declares
# no vault standard and inherits its token getters, so before #3431 it matched
# no classifier and exposed no getter — three contracts read, zero facts out,
# and `derive_invariants` reported `no-target` on a target `incentive_sim`
# typed `vault` in the same phase.
BASKET = """
pragma solidity ^0.8.20;
contract Basket is IBasket, ERC20Upgradeable {
    address[] public tokens;
    uint256[] public weights;
    uint256 public ibRatio;

    function mint(uint256 amount) external {
        for (uint256 i = 0; i < tokens.length; i++) {
            IERC20(tokens[i]).transferFrom(msg.sender, address(this), amount);
        }
        _mint(msg.sender, amount);
    }

    function burn(uint256 amount) external {
        _burn(msg.sender, amount);
        for (uint256 i = 0; i < tokens.length; i++) {
            IERC20(tokens[i]).transfer(msg.sender, amount);
        }
    }
}
"""


class TestTokenisedBasketIsAVaultShape:
    """#3431 — the three structural halves, not a declared standard."""

    def _facts(self, source=BASKET, fingerprint=None):
        facts, _srcs, contracts = extract_facts(
            [("contracts/Basket.sol", source)], fingerprint)
        return {(name, args) for name, args in facts}, contracts

    def test_an_inherited_erc20_base_types_the_contract(self):
        # `\\bERC20\\b` does not match `ERC20Upgradeable` (the trailing `U` is a
        # word char), so the contract typed as nothing at all.
        facts, contracts = self._facts()
        assert contracts == ["Basket"]
        assert ("is_erc20", ("Basket",)) in facts

    def test_inherited_getters_are_preconditions(self):
        # `_has_getter` is body-scoped, so `totalSupply`/`balanceOf` looked
        # absent and every getter-gated rule stayed unfired.
        facts, _ = self._facts()
        assert ("has_getter", ("Basket", "totalSupply")) in facts
        assert ("has_getter", ("Basket", "balanceOf")) in facts
        # ...but the bases declare no vault getter, so this stays absent rather
        # than vouching for a call that would not compile.
        assert ("has_getter", ("Basket", "convertToAssets")) not in facts

    def test_the_basket_shape_is_recognised(self):
        facts, _ = self._facts()
        assert ("is_tokenised_basket", ("Basket",)) in facts

    def test_a_plain_erc20_is_not_a_basket(self):
        # No custody of a token set: a share token alone is not vault-shaped.
        plain = ("pragma solidity ^0.8.20;\ncontract Tok is ERC20Upgradeable {\n"
                 "    uint256 public ibRatio;\n"
                 "    function f() external {}\n}\n")
        facts, _ = self._facts(plain)
        assert ("is_erc20", ("Tok",)) in facts
        assert ("is_tokenised_basket", ("Tok",)) not in facts

    def test_a_token_sink_with_no_ratio_is_not_a_basket(self):
        no_ratio = BASKET.replace("    uint256 public ibRatio;\n", "")
        facts, _ = self._facts(no_ratio)
        assert ("is_tokenised_basket", ("Basket",)) not in facts

    def test_the_p1_category_supplies_an_unrecognised_ratio_name(self):
        # `incentive_sim` reads `fingerprint.category` and typed this `vault`.
        # A protocol-specific ratio name is a gap in the vocabulary, not
        # evidence the contract is not vault-shaped.
        odd = BASKET.replace("ibRatio", "kuiperBackingScalar")
        facts, _ = self._facts(odd)
        assert ("is_tokenised_basket", ("Basket",)) not in facts
        facts, _ = self._facts(odd, {"category": "index-fund vault"})
        assert ("is_tokenised_basket", ("Basket",)) in facts

    def test_the_p1_category_alone_does_not_type_a_contract(self):
        facts, _ = self._facts(
            "pragma solidity ^0.8.20;\ncontract Gov { function vote() external {} }",
            {"category": "vault"})
        assert ("is_tokenised_basket", ("Gov",)) not in facts

    def test_the_derivation_produces_candidates(self, tmp_path):
        result = run_invariant_derivation(
            tmp_path, [("contracts/Basket.sol", BASKET)]).to_dict()
        assert result["status"] != "no-target"
        assert result["factsExtracted"] > 0
        ids = {c["id"] for c in result["candidateInvariants"]}
        # the basket's own property, the vault-family inflation target it
        # inherits from `is_vault`, and the ERC20 bound the inherited getters
        # unlocked
        assert "basket_index_ratio_positive" in ids
        assert "vault_inflation_first_depositor" in ids
        assert "erc20_balance_within_supply" in ids

    def test_the_ratio_property_is_machine_checkable(self, tmp_path):
        result = run_invariant_derivation(
            tmp_path, [("contracts/Basket.sol", BASKET)]).to_dict()
        [ratio] = [c for c in result["candidateInvariants"]
                   if c["id"] == "basket_index_ratio_positive"]
        assert ratio["machineCheckable"] is True
        assert ratio["expression"] == "target.ibRatio() > 0"


class TestNoTargetSaysWhy:
    """#3431 — an empty derivation must not read the same for two causes."""

    def test_nothing_readable_is_distinguished_from_nothing_recognised(
            self, tmp_path):
        interfaces = run_invariant_derivation(
            tmp_path,
            [("contracts/IThing.sol",
              "pragma solidity 0.8.7;\ninterface IThing { function f() external; }")],
        ).to_dict()
        assert interfaces["status"] == "no-target"
        assert "no instantiable contract" in interfaces["notes"]

        unknown = run_invariant_derivation(
            tmp_path,
            [("contracts/Thing.sol",
              "pragma solidity 0.8.7;\ncontract Thing { function f() external {} }")],
        ).to_dict()
        assert unknown["status"] == "no-target"
        assert "Thing" in unknown["notes"]
        assert "shape vocabulary" in unknown["notes"]
