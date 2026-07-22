"""model_extract — protocol → TLA⁺ / Alloy transition-system model (#2102)."""

from __future__ import annotations

from audit_core.modelcheck.model_extract import (
    Action,
    Adversary,
    ProtocolModel,
    StateVar,
    actions_from_abi,
    adversary_from_threat,
    model_from_artifacts,
    render,
)


def _vault_model() -> ProtocolModel:
    return ProtocolModel(
        name="Vault",
        state_vars=(
            StateVar("balance", "Int", "0"),
            StateVar("paused", "Bool", "0"),
        ),
        actions=(
            Action("deposit", ("amount",), guard="~paused", effect=("balance' = balance + amount",)),
            Action("withdraw", ("amount",), guard="amount <= balance",
                   effect=("balance' = balance - amount",)),
        ),
        adversary=Adversary(oracle_var="price", oracle_bound=5),
    )


class TestActionsFromAbi:
    def test_drops_view_functions(self):
        abi = [
            {"name": "deposit", "stateMutability": "nonpayable", "inputs": [{"name": "amt"}]},
            {"name": "totalAssets", "stateMutability": "view", "inputs": []},
        ]
        actions = actions_from_abi(abi)
        assert [a.name for a in actions] == ["deposit"]
        assert actions[0].params == ("amt",)

    def test_drops_internal(self):
        abi = [{"name": "_helper", "visibility": "internal", "inputs": []}]
        assert actions_from_abi(abi) == []

    def test_skeleton_signature_shape(self):
        fns = [{"signature": "swap(uint256,uint256)", "visibility": "external", "mutability": ""}]
        actions = actions_from_abi(fns)
        assert actions[0].name == "swap"


class TestAdversaryFromThreat:
    def test_oracle_enabled_when_price_present(self):
        adv = adversary_from_threat({"notes": "reads a Chainlink oracle for price"})
        assert adv.oracle_var == "price"

    def test_flashloan_enabled_on_balance(self):
        adv = adversary_from_threat({"assets": "pooled balance held by the vault"})
        assert adv.flash_loan_var == "balance"

    def test_no_moves_when_irrelevant(self):
        adv = adversary_from_threat({"kind": "a pure math library"})
        assert not adv.any_move()


class TestChangedVars:
    def test_changed_vars(self):
        a = Action("f", effect=("x' = x + 1", "y' = 0"))
        assert a.changed_vars() == frozenset({"x", "y"})


class TestRenderTla:
    def test_module_header_and_spec(self):
        tla = _vault_model().to_tla()
        assert tla.startswith("---- MODULE Vault ----")
        assert "Spec == Init /\\ [][Next]_vars" in tla
        assert tla.rstrip().endswith("====")

    def test_variables_declared(self):
        tla = _vault_model().to_tla()
        assert "VARIABLES balance, paused, price" in tla

    def test_init_values(self):
        tla = _vault_model().to_tla()
        assert "/\\ balance = 0" in tla
        assert "/\\ paused = FALSE" in tla

    def test_action_uses_guard_and_effect(self):
        tla = _vault_model().to_tla()
        assert "/\\ ~paused" in tla
        assert "/\\ balance' = balance + amount" in tla

    def test_unchanged_computed(self):
        tla = _vault_model().to_tla()
        # deposit changes only balance → paused and price are UNCHANGED.
        assert "UNCHANGED" in tla

    def test_adversary_oracle_move_in_next(self):
        tla = _vault_model().to_tla()
        assert "Adversary ==" in tla
        assert "price' \\in (price - 5) .. (price + 5)" in tla
        assert "\\/ Adversary" in tla

    def test_existential_binder_for_params(self):
        tla = _vault_model().to_tla()
        assert "\\E amount \\in 0 .. MaxAmount : deposit(amount)" in tla


class TestRenderAlloy:
    def test_alloy_module_and_ordering(self):
        alloy = _vault_model().to_alloy()
        assert alloy.startswith("module Vault")
        assert "open util/ordering[State] as ord" in alloy
        assert "sig State {" in alloy

    def test_alloy_has_action_preds(self):
        alloy = _vault_model().to_alloy()
        assert "pred deposit[s, s': State]" in alloy
        assert "fact traces {" in alloy


class TestModelFromArtifacts:
    def test_end_to_end(self):
        model = model_from_artifacts(
            "Lending",
            state_vars=[StateVar("debt", "Int", "0")],
            functions=[{"name": "borrow", "inputs": [{"name": "amt"}]},
                       {"name": "getPrice", "stateMutability": "view", "inputs": []}],
            threat={"desc": "uses an oracle price to value collateral"},
        )
        assert [a.name for a in model.actions] == ["borrow"]
        assert model.adversary.oracle_var == "price"
        tla = model.to_tla()
        assert "MODULE Lending" in tla

    def test_render_dispatch(self):
        m = _vault_model()
        assert render(m, "tla").startswith("---- MODULE")
        assert render(m, "alloy").startswith("module Vault")

    def test_render_rejects_unknown_dialect(self):
        import pytest
        with pytest.raises(ValueError):
            render(_vault_model(), "coq")


class TestToDict:
    def test_round_trips_shape(self):
        d = _vault_model().to_dict()
        assert d["name"] == "Vault"
        assert {a["name"] for a in d["actions"]} == {"deposit", "withdraw"}
        assert d["adversary"]["oracleVar"] == "price"
