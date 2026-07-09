"""Tests for the CosmWasm p2 threat-model emit (#645)."""

from __future__ import annotations

import json

from audit_core.cosmwasm import artefacts, taxonomy
from audit_core.cosmwasm.threat_model import run_threat_model

# A contract exercising every risk surface: migrate, reply/SubMsg, IBC, native
# funds + cw20, an oracle query, and an unbounded map iteration.
RICH = '''
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(deps: DepsMut, env: Env, info: MessageInfo, msg: InstantiateMsg) -> Result<Response, ContractError> { Ok(Response::default()) }
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn execute(deps: DepsMut, env: Env, info: MessageInfo, msg: ExecuteMsg) -> Result<Response, ContractError> {
    ensure!(info.sender == ADMIN.load(deps.storage)?, ContractError::Unauthorized {});
    let sub = SubMsg::reply_on_success(wasm_msg, 1u64);
    must_pay(&info, "uatom")?;
    let bank = BankMsg::Send { to_address: info.sender.to_string(), amount: vec![] };
    let price: PriceResponse = deps.querier.query(&WasmQuery::Smart { .. }.into())?;
    for k in BALANCES.keys(deps.storage, None, None, Order::Ascending) { let _ = k; }
    let recv: Cw20ReceiveMsg = from_json(&msg)?;
    Ok(Response::new().add_submessage(sub).add_message(bank))
}
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn reply(deps: DepsMut, env: Env, msg: Reply) -> Result<Response, ContractError> {
    match msg.id { 1u64 => Ok(Response::default()), _ => Err(ContractError::Unauthorized {}) }
}
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn migrate(deps: DepsMut, env: Env, msg: MigrateMsg) -> Result<Response, ContractError> {
    set_contract_version(deps.storage, CONTRACT_NAME, CONTRACT_VERSION)?;
    Ok(Response::default())
}
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn ibc_packet_receive(deps: DepsMut, env: Env, msg: IbcPacketReceiveMsg) -> Result<IbcReceiveResponse, Never> { Ok(IbcReceiveResponse::new()) }
'''

# A minimal contract: instantiate + execute + query only, no risk surfaces.
MINIMAL = '''
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn instantiate(deps: DepsMut, env: Env, info: MessageInfo, msg: InstantiateMsg) -> Result<Response, ContractError> { Ok(Response::default()) }
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn execute(deps: DepsMut, env: Env, info: MessageInfo, msg: ExecuteMsg) -> Result<Response, ContractError> { Ok(Response::default()) }
#[cfg_attr(not(feature = "library"), entry_point)]
pub fn query(deps: Deps, env: Env, msg: QueryMsg) -> StdResult<Binary> { to_json_binary(&"ok") }
'''

EXECUTE_SCHEMA = {
    "title": "ExecuteMsg",
    "oneOf": [
        {"type": "object", "required": ["transfer"],
         "properties": {"transfer": {"type": "object", "properties": {"amount": {}}}}},
        {"type": "object", "required": ["migrate_admin"],
         "properties": {"migrate_admin": {"type": "object", "properties": {}}}},
    ],
}


def _pkg(tmp_path, body, with_schema=False):
    pkg = tmp_path / "src"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "contract.rs").write_text(body)
    (tmp_path / "Cargo.toml").write_text('[dependencies]\ncosmwasm-std = "1.5"\n')
    if with_schema:
        raw = tmp_path / "schema" / "raw"
        raw.mkdir(parents=True)
        (raw / "execute.json").write_text(json.dumps(EXECUTE_SCHEMA))
    return tmp_path


def _by_name(items, name):
    return next(i for i in items if i["name"] == name)


class TestShape:
    def test_top_level_keys(self, tmp_path):
        tm = run_threat_model(_pkg(tmp_path, RICH))
        assert set(tm) >= {"actors", "trustBoundaries", "invariants", "assumptions"}
        assert tm["chain"] == "cosmos"
        assert isinstance(tm["actors"], list)
        assert isinstance(tm["trustBoundaries"], list)
        assert isinstance(tm["invariants"], list)
        assert isinstance(tm["assumptions"], list)


class TestActors:
    def test_core_actor_set(self, tmp_path):
        actors = run_threat_model(_pkg(tmp_path, RICH))["actors"]
        names = {a["name"] for a in actors}
        assert {"info.sender", "contract-admin", "migrate-authority",
                "ibc-counterparty"} <= names

    def test_presence_tracks_surface(self, tmp_path):
        rich = run_threat_model(_pkg(tmp_path, RICH))["actors"]
        assert _by_name(rich, "migrate-authority")["present"] is True
        assert _by_name(rich, "ibc-counterparty")["present"] is True

    def test_absent_surfaces_flagged(self, tmp_path):
        minimal = run_threat_model(_pkg(tmp_path, MINIMAL))["actors"]
        assert _by_name(minimal, "info.sender")["present"] is True
        assert _by_name(minimal, "migrate-authority")["present"] is False
        assert _by_name(minimal, "ibc-counterparty")["present"] is False

    def test_powers_seeded_from_schema(self, tmp_path):
        actors = run_threat_model(_pkg(tmp_path, RICH, with_schema=True))["actors"]
        powers = _by_name(actors, "info.sender")["powers"]
        assert set(powers) == {"transfer", "migrate_admin"}


class TestTrustBoundaries:
    def test_expected_boundaries(self, tmp_path):
        bnds = run_threat_model(_pkg(tmp_path, RICH))["trustBoundaries"]
        names = {b["name"] for b in bnds}
        assert {"submsg-reply-dispatch", "cw20-vs-native-funds",
                "migrate-entrypoint", "ibc-packet-handlers", "oracle-queries"} <= names

    def test_categories_tie_to_taxonomy(self, tmp_path):
        bnds = run_threat_model(_pkg(tmp_path, RICH))["trustBoundaries"]
        known = set(taxonomy.ids())
        for b in bnds:
            assert b["category"] in known
            assert b["assumptions"] and b["riskLevel"]

    def test_migrate_boundary_presence(self, tmp_path):
        rich = run_threat_model(_pkg(tmp_path / "r", RICH))["trustBoundaries"]
        minimal = run_threat_model(_pkg(tmp_path / "m", MINIMAL))["trustBoundaries"]
        assert next(b for b in rich if b["name"] == "migrate-entrypoint")["present"]
        assert not next(
            b for b in minimal if b["name"] == "migrate-entrypoint")["present"]
        assert next(b for b in rich if b["name"] == "oracle-queries")["present"]


class TestInvariants:
    def test_core_invariants(self, tmp_path):
        invs = run_threat_model(_pkg(tmp_path, RICH))["invariants"]
        ids = {i["id"] for i in invs}
        assert {"funds-conservation", "reply-id-handling-completeness",
                "admin-gated-state-transitions", "no-unbounded-iteration"} <= ids

    def test_related_tie_to_taxonomy(self, tmp_path):
        invs = run_threat_model(_pkg(tmp_path, RICH))["invariants"]
        known = set(taxonomy.ids())
        for inv in invs:
            assert inv["category"] in known
            assert inv["related"] and all(r in known for r in inv["related"])

    def test_iteration_presence_tracks_source(self, tmp_path):
        rich = run_threat_model(_pkg(tmp_path / "r", RICH))["invariants"]
        minimal = run_threat_model(_pkg(tmp_path / "m", MINIMAL))["invariants"]
        assert next(
            i for i in rich if i["id"] == "no-unbounded-iteration")["present"]
        assert not next(
            i for i in minimal if i["id"] == "no-unbounded-iteration")["present"]


class TestAssumptions:
    def test_baseline_and_conditional(self, tmp_path):
        rich = run_threat_model(_pkg(tmp_path / "r", RICH))["assumptions"]
        minimal = run_threat_model(_pkg(tmp_path / "m", MINIMAL))["assumptions"]
        assert rich and minimal
        rich_text = " ".join(a["assumption"] for a in rich).lower()
        assert "ibc" in rich_text and "migrate" in rich_text
        min_text = " ".join(a["assumption"] for a in minimal).lower()
        assert "ibc" not in min_text
        for a in rich:
            assert set(a) >= {"assumption", "enforcedInCode",
                              "enforcementLocation", "breakageConsequence"}


class TestArtefact:
    def test_registered_and_template_valid(self):
        assert "threat-model.json" in artefacts.ARTEFACTS
        root = artefacts.templates_root()
        data = json.loads((root / "threat-model.json").read_text())
        assert set(data) >= {"actors", "trustBoundaries", "invariants", "assumptions"}

    def test_init_scaffolds_threat_model(self, tmp_path):
        out = artefacts.init_cosmwasm_output(tmp_path)
        assert (out / "threat-model.json").is_file()


class TestCli:
    def test_cli_writes_artefact(self, tmp_path, monkeypatch):
        import sys

        from audit_core.cli import main

        pkg = _pkg(tmp_path, RICH)
        out = tmp_path / "out"
        monkeypatch.setattr(
            sys, "argv",
            ["audit-core", "cosmwasm-threat-model", str(pkg),
             "--output-dir", str(out)],
        )
        main()
        data = json.loads((out / "cosmwasm" / "threat-model.json").read_text())
        assert data["chain"] == "cosmos"
        assert {a["name"] for a in data["actors"]} >= {"info.sender",
                                                       "migrate-authority"}
