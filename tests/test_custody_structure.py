"""Structured value custody: the ledgers, not a caption. (#3323)

`valueCustody` was a display string — a file path and a guessed role — so no
consumer could act on it, which is why the structural invariant families
re-derived value-holding state from source and the lane briefings had to be
hand-written. The reference case is Connext's `routerBalances`.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.phases.p1_fingerprinting.custody_structure import (
    extract_custody,
    find_custodied_assets,
    find_ledgers,
)
from audit_core.phases.p5_dynamic_analysis.invariant_families import (
    extract_facts,
    facts_from_custody,
)

TM = "contracts/TransactionManager.sol"

CONNEXT = """
contract TransactionManager {
  mapping(address => mapping(address => uint256)) public routerBalances;
  uint256 public totalFees;

  function addLiquidity(uint256 amount, address assetId) external payable {
    routerBalances[msg.sender][assetId] += amount;
  }
  function removeLiquidity(uint256 amount, address assetId) external {
    routerBalances[msg.sender][assetId] -= amount;
  }
  function fulfill(TransactionData calldata txData, uint256 relayerFee) external {
    routerBalances[txData.router][txData.receivingAssetId] += relayerFee;
  }
  function prepare(uint256 amount, address assetId) external payable {
    routerBalances[msg.sender][assetId] -= amount;
  }
}
"""

FIXED_TOKEN = """
contract Vault {
  mapping(address => uint256) public shares;
  IERC20 public immutable asset;
  function deposit(uint256 a) external { shares[msg.sender] += a; }
}
"""


def _by_name(text: str = CONNEXT) -> dict:
    return {x.name: x for x in find_ledgers(text, TM)}


class TestLedgerExtraction:
    def test_names_the_ledger_with_its_type_and_key_path(self) -> None:
        """The acceptance case: `routerBalances` with its type and key path."""
        led = _by_name()["routerBalances"]
        assert led.type == "mapping(address => mapping(address => uint256))"
        assert led.keyPath == ("holder", "asset")
        assert led.file == TM
        assert led.line == 3

    def test_credit_and_debit_sites_are_separated(self) -> None:
        led = _by_name()["routerBalances"]
        assert set(led.creditSites) == {"addLiquidity", "fulfill"}
        assert set(led.debitSites) == {"removeLiquidity", "prepare"}

    def test_a_scalar_holder_has_an_empty_key_path(self) -> None:
        assert _by_name()["totalFees"].keyPath == ()

    def test_an_unwritten_ledger_is_still_emitted(self) -> None:
        """A ledger nothing writes is a finding. Dropping the row would make it
        indistinguishable from "there is no such ledger"."""
        led = _by_name()["totalFees"]
        assert led.creditSites == () and led.debitSites == ()
        assert "totalFees" in extract_custody([(TM, CONNEXT)])["summary"][
            "unwrittenLedgers"
        ]

    def test_a_reset_to_zero_counts_as_a_debit(self) -> None:
        src = """
        contract C {
          mapping(address => uint256) public bal;
          function wipe(address a) external { bal[a] = 0; }
        }
        """
        assert find_ledgers(src, "C.sol")[0].debitSites == ("wipe",)

    def test_a_read_back_assignment_counts_as_a_credit(self) -> None:
        src = """
        contract C {
          mapping(address => uint256) public bal;
          function add(address a, uint256 x) external { bal[a] = bal[a] + x; }
        }
        """
        assert find_ledgers(src, "C.sol")[0].creditSites == ("add",)

    def test_declarations_in_comments_are_ignored(self) -> None:
        src = "contract C {\n  // mapping(address => uint256) public ghost;\n}\n"
        assert find_ledgers(src, "C.sol") == []


class TestCustodiedAssets:
    def test_a_caller_supplied_asset_is_named_as_such(self) -> None:
        """Whether the token is attacker-chosen decides the weird-token surface."""
        assets = {a.kind: a for a in find_custodied_assets(CONNEXT)}
        assert "caller-supplied" in assets["erc20"].selector
        assert "assetId" in assets["erc20"].evidence

    def test_a_fixed_token_is_named_by_its_state_variable(self) -> None:
        assets = {a.kind: a for a in find_custodied_assets(FIXED_TOKEN)}
        assert assets["erc20"].selector == "asset"
        assert "caller-supplied" not in assets["erc20"].selector

    def test_native_custody_is_detected_with_its_evidence(self) -> None:
        assets = {a.kind: a for a in find_custodied_assets(CONNEXT)}
        assert assets["native"].kind == "native"
        assert assets["native"].evidence

    def test_a_contract_holding_nothing_reports_nothing(self) -> None:
        assert find_custodied_assets("contract C { uint256 x; }") == []


class TestArtifactShape:
    def test_empty_is_distinguishable_from_no_custody(self) -> None:
        """"nothing was located" must not serialise as "holds no value".

        The fixture used to be `uint256 x;`, which only produced no ledger
        because the scalar pattern demanded a visibility keyword — a bare
        `uint256` state variable IS a scalar value holder, and reading it is the
        point of #3625. A contract with no numeric state is the honest fixture
        for "nothing located".
        """
        empty = extract_custody([("C.sol", "contract C { address owner; }")])
        assert empty["ledgers"] == []
        assert "nothing was located" in empty["summary"]["note"]

    def test_one_ledger_per_name_across_files(self) -> None:
        out = extract_custody([(TM, CONNEXT), ("copy/TM.sol", CONNEXT)])
        assert [x["name"] for x in out["ledgers"]].count("routerBalances") == 1

    def test_asset_kinds_are_summarised(self) -> None:
        out = extract_custody([(TM, CONNEXT)])
        assert out["summary"]["assetKinds"] == ["erc20", "native"]


class TestFamiliesConsumeIt:
    def test_families_bind_to_the_ledger_custody_names(self) -> None:
        """The acceptance criterion: `invariant_families` consumes this instead
        of re-deriving from source."""
        custody = extract_custody([(TM, CONNEXT)])
        facts = facts_from_custody(custody, CONNEXT)
        assert facts.ledgers == ("routerBalances",)
        assert facts.custodies_value is True
        assert facts.holds_native is True

    def test_a_scalar_total_is_not_offered_as_a_per_holder_ledger(self) -> None:
        """Summing a scalar over the actor set would be nonsense; only a keyed
        ledger is a per-holder claim."""
        facts = facts_from_custody(extract_custody([(TM, CONNEXT)]), CONNEXT)
        assert "totalFees" not in facts.ledgers

    def test_an_older_artifact_falls_back_to_source_derivation(self) -> None:
        """A run against a pre-#3323 artifact must be unchanged, not factless."""
        assert facts_from_custody({}, CONNEXT).ledgers == extract_facts(
            CONNEXT,
        ).ledgers

    def test_a_structure_less_custody_block_falls_back(self) -> None:
        legacy = {"direct": ["contracts/TransactionManager.sol (bridge custody)"]}
        assert facts_from_custody(legacy, CONNEXT).ledgers == ("routerBalances",)


# ── a uint mapping is not automatically a value ledger (#3311) ─────────────

_BRIDGE = """
contract Bridge {
    mapping(address => uint256) public state_lastBatchNonces;
    mapping(address => uint256) public balances;
    uint256 public feeBps;

    function submitBatch(address token, uint256 nonce) external {
        require(state_lastBatchNonces[token] < nonce, "nonce");
        state_lastBatchNonces[token] = nonce;
    }

    function deposit(uint256 a) external { balances[msg.sender] += a; }
    function withdraw(uint256 a) external { balances[msg.sender] -= a; }
    function setFee(uint256 b) external { feeBps = b; }
}
"""


class TestLedgerClassification:
    def test_replay_nonce_is_not_a_value_ledger(self):
        """Type selection cannot tell accounting from any other uint mapping.
        Calling both "ledger" pointed a bridge's value-flow map at its two replay
        nonces while `valueCustody.direct` sat empty."""
        led = {x.name: x for x in find_ledgers(_BRIDGE, "src/Bridge.sol")}
        assert led["balances"].classification == "value-ledger"
        assert led["state_lastBatchNonces"].classification != "value-ledger"
        assert led["feeBps"].classification != "value-ledger"

    def test_credited_and_debited_is_what_makes_it_accounting(self):
        led = {x.name: x for x in find_ledgers(_BRIDGE, "src/Bridge.sol")}
        bal = led["balances"]
        assert bal.creditSites and bal.debitSites
        # A config knob is written but never accumulated.
        assert led["feeBps"].classification == "counter-or-config"

    def test_summary_separates_candidates_from_confirmed_accounting(self):
        r = extract_custody([("src/Bridge.sol", _BRIDGE)])
        s = r["summary"]
        assert s["ledgerCount"] == 3          # type-selected candidates
        assert s["valueLedgerCount"] == 1      # credited AND debited
        assert s["valueLedgers"] == ["balances"]
        assert "state_lastBatchNonces" in s["counterOrConfig"]
        # Every row still carries its classification for downstream filtering.
        assert all("classification" in x for x in r["ledgers"])


class TestStructLedgerDeclaredInAnotherFile:
    """`extract_custody` resolves struct value types corpus-wide. (#3766)

    Third copy of the per-file struct resolution. `mapping(address =>
    DepositInfo) deposits` is the ERC-4337 EntryPoint's entire native-ETH
    ledger, and `DepositInfo` is declared in `IStakeManager.sol`, so the
    `ledgers` list came back without the only ledger the contract has.
    """

    _IFACE = """
interface IStakeManagerLike {
  struct DepositInfo { uint256 deposit; uint112 stake; }
}
"""
    _MANAGER = """
contract StakeManagerLike is IStakeManagerLike {
  mapping(address => DepositInfo) private deposits;
  function balanceOf(address a) public view returns (uint256) {
    return deposits[a].deposit;
  }
}
"""

    def test_ledger_is_listed_when_its_struct_lives_in_the_interface(self):
        alone = extract_custody([("StakeManagerLike.sol", self._MANAGER)])
        assert [x["name"] for x in alone["ledgers"]] == []

        both = extract_custody([
            ("IStakeManagerLike.sol", self._IFACE),
            ("StakeManagerLike.sol", self._MANAGER),
        ])
        led = {x["name"]: x for x in both["ledgers"]}
        assert "deposits" in led
        # Credited and debited only through a struct field, so it is correctly
        # classified as unwritten rather than promoted to a value-ledger: the
        # fix restores the ROW, it does not invent accounting evidence.
        assert led["deposits"]["classification"] == "unwritten"
