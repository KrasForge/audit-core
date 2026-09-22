"""Lock-in for the p2 invariants -> p5 harness contract (#1254).

The p2 ``InvariantEntry`` carries the invariant text only in ``description`` (it
has no ``expression``/``solidity``/``check`` field). ``invariants_from_artefacts``
used to read only those nonexistent keys, so every p2 invariant fell through to a
non-asserting ``// TODO`` stub — a harness that can never fail, giving false
formal-verification assurance. These tests pin that a ``description`` which is a
checkable Solidity expression over ``target`` now becomes a real assertion, while
a prose description still stubs (it would not compile if asserted verbatim).
"""

from __future__ import annotations

import re

from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    EntryPoint,
    Invariant,
    _constructor_params,
    _default_value,
    _primary_contract,
    extract_entry_points,
    generate_handler,
    generate_invariants,
    ghost_invariants,
    invariant_coverage,
    invariants_from_artefacts,
    select_target_contract,
    write_harness,
)


def _suite(artefact: dict) -> str:
    invs = invariants_from_artefacts(artefact)
    return generate_invariants("Vault", "src/Vault.sol", invs)


def _setup_body(suite: str) -> str:
    """The statements inside the generated ``setUp()`` — used to prove the deploy
    references only identifiers that are in scope there (never the handler-scoped
    ``actor`` local). (#1819)"""
    m = re.search(
        r"function setUp\(\) public virtual \{(.*?)\n    \}", suite, re.DOTALL)
    assert m, "setUp() not found in generated suite"
    return m.group(1)


def test_checkable_description_becomes_real_assertion():
    # An InvariantEntry whose `description` is a self-contained Solidity boolean
    # expression over the deployed target must be asserted, not stubbed.
    artefact = {"accounting": [
        {"id": "acc-solvency",
         "description": "target.totalAssets() >= target.totalDebt()"},
    ]}
    s = _suite(artefact)
    assert (
        'assertTrue(target.totalAssets() >= target.totalDebt(), "acc-solvency");'
        in s
    )
    # ... and the non-asserting stub marker is not emitted for it.
    assert "// TODO: encode invariant: target.totalAssets()" not in s


def test_prose_description_still_stubs():
    # A natural-language description references no in-scope symbol, so asserting
    # it verbatim would not compile: it must stay an explicit reviewer stub.
    artefact = {"authorization": [
        {"id": "auth-upgrade",
         "description": "Only authorised admin can upgrade implementation"},
    ]}
    s = _suite(artefact)
    assert (
        "// TODO: encode invariant: "
        "Only authorised admin can upgrade implementation" in s
    )
    assert "assertTrue(" not in s


def test_explicit_expression_field_still_asserts():
    # Producers that do supply an explicit `expression` key keep working.
    artefact = {"invariants": [
        {"id": "x", "expression": "target.a() > 0", "description": "a positive"},
    ]}
    s = _suite(artefact)
    assert 'assertTrue(target.a() > 0, "x");' in s


# -- first-class formal expression carried p2 -> p5 (#1308) ------------------


def test_formal_expression_asserts_and_is_machine_checked():
    # An InvariantEntry-shaped dict carrying the first-class `expression` field
    # (p2's #1308 output) must compile to a real assertTrue over target — not a
    # TODO stub — and be counted as machine-checked, while the prose sibling with
    # no expression stays a descriptive-only stub.
    artefact = {"accounting": [
        {"id": "acc-solvency", "category": "accounting",
         "description": "shares are worth no more than assets held",
         "expression": "target.totalAssets() >= target.totalDebt()",
         "expressionLang": "solidity"},
        {"id": "auth-only-admin", "category": "authorization",
         "description": "Only admin can upgrade", "expression": ""},
    ]}
    invs = invariants_from_artefacts(artefact)
    s = generate_invariants("Vault", "src/Vault.sol", invs)
    assert 'assertTrue(target.totalAssets() >= target.totalDebt(), "acc-solvency");' in s
    assert "// TODO: encode invariant: Only admin can upgrade" in s

    cov = invariant_coverage(invs)
    assert "acc-solvency" in cov["machineChecked"]
    assert "auth-only-admin" in cov["descriptiveOnly"]
    assert cov["machineCheckedCount"] == 1
    assert cov["descriptiveOnlyCount"] == 1


def test_non_solidity_expression_lang_is_not_asserted_in_solidity_suite():
    # A CVL/Scribble expression is not compilable in the Solidity suite, so the
    # first-class `expression` must be ignored there (the reviewer stub stands);
    # the Certora/Scribble generators consume that binding instead.
    artefact = {"invariants": [
        {"id": "cvl-1", "description": "supply conserved",
         "expression": "sum(balanceOf) == totalSupply", "expressionLang": "cvl"},
    ]}
    invs = invariants_from_artefacts(artefact)
    s = generate_invariants("Vault", "src/Vault.sol", invs)
    assert "assertTrue(" not in s
    assert "// TODO: encode invariant: supply conserved" in s


def test_manifest_reports_machine_checked_split(tmp_path):
    # write_harness must surface the machine-checked vs descriptive-only split so
    # p6/p8/coverage can report which invariants are actually verified.
    eps = [EntryPoint("deposit", ("uint256",), "nonpayable")]
    invs = [
        Invariant("checked", "target.a() >= target.b()", "desc"),
        Invariant("prose", "", "only admin"),
    ]
    manifest = write_harness(tmp_path, "Vault", "src/Vault.sol", eps, invs)
    assert manifest["machineChecked"] == ["checked"]
    assert manifest["descriptiveOnly"] == ["prose"]
    assert manifest["invariantCoverage"]["machineCheckedCount"] == 1


# -- interface / struct param defaults (#1117) -------------------------------

_SOURCE = """\
contract Vault {
    struct Rebalance { uint256 lo; uint256 hi; }

    function setOracle(IOracle oracle) external {}
    function rebalance(Rebalance memory params) external {}
    function deposit(uint256 amt, address to) external {}
}
"""


def test_interface_and_struct_params_yield_compilable_defaults():
    # `_default_value` used to return a bare `0` for every non-value type, so an
    # interface param compiled to `setOracle(0)` and a struct to `rebalance(0)`,
    # neither of which compiles. An interface param must now cast the zero
    # address to the interface type; a struct param must bind a zero-initialised
    # memory local; and plain uint/address params must be unchanged. (#1117)
    eps = extract_entry_points(_SOURCE)
    h = generate_handler("Vault", "src/Vault.sol", eps)

    # interface param -> cast default, never the uncompilable bare `0`.
    assert "try target.setOracle(IOracle(address(0))) {} catch {}" in h
    assert "setOracle(0)" not in h

    # struct param -> zero-initialised memory local, never a bare `0`.
    assert "Rebalance memory _p0;" in h
    assert "try target.rebalance(_p0) {} catch {}" in h
    assert "rebalance(0)" not in h

    # primitives: fuzzed uint + address now drawn from the actor set (not pinned
    # to the pranked caller), so cross-actor states are reachable. (#1144) The
    # deposit is a value-flow entry point, so it also bumps its ghost accumulator
    # on success. (#1142)
    assert (
        "try target.deposit(p0, actors[p1Seed % actors.length]) "
        "{ ghost_sumDeposits += p0; } catch {}" in h
    )


# -- out-of-scope struct params are skipped, not emitted broken (#1963) ------

_AA_SOURCE = """\
import {UserOperation} from "account-abstraction/interfaces/UserOperation.sol";

contract MagicSpend {
    struct WithdrawRequest { address asset; uint256 amount; }

    function validatePaymasterUserOp(UserOperation calldata userOp) external {}
    function withdraw(WithdrawRequest memory req) external {}
    function ownerWithdraw(address asset, uint256 amount) external {}
}
"""


def test_out_of_scope_struct_param_entry_point_is_skipped():
    # #1963: `UserOperation` is a struct declared in ANOTHER file, so the handler
    # (which imports only the target contract) cannot reference it — emitting
    # `UserOperation memory _p0;` would not compile. That entry point must be
    # skipped so the generated suite builds. Functions taking only in-scope types
    # (WithdrawRequest is declared in-source; ownerWithdraw is all value types)
    # are still driven.
    eps = extract_entry_points(_AA_SOURCE, "MagicSpend")
    by_name = {e.name: e for e in eps}
    # the UserOperation param is flagged out-of-scope; the in-source struct is not.
    assert by_name["validatePaymasterUserOp"].unscoped_params == (0,)
    assert by_name["withdraw"].unscoped_params == ()

    h = generate_handler("MagicSpend", "src/MagicSpend.sol", eps)
    # the out-of-scope struct never reaches the handler source.
    assert "UserOperation" not in h
    assert "h_validatePaymasterUserOp" not in h
    # drivable functions are still generated.
    assert "h_ownerWithdraw" in h
    assert "h_withdraw" in h

    # the suite wires selectors only for driven handlers, so it stays consistent.
    suite = generate_invariants("MagicSpend", "src/MagicSpend.sol", [], eps)
    assert "UserOperation" not in suite
    assert "Handler.h_validatePaymasterUserOp.selector" not in suite
    assert "Handler.h_ownerWithdraw.selector" in suite


def test_manifest_functions_exclude_skipped_struct_entry_points():
    # #1963: write_harness's driven-function list must not advertise an entry
    # point the handler skipped as un-constructable.
    import tempfile
    from pathlib import Path as _P

    eps = extract_entry_points(_AA_SOURCE, "MagicSpend")
    with tempfile.TemporaryDirectory() as d:
        manifest = write_harness(_P(d), "MagicSpend", "src/MagicSpend.sol", eps, [])
    assert "validatePaymasterUserOp" not in manifest["functions"]
    assert "ownerWithdraw" in manifest["functions"]


def test_default_value_primitives_unchanged_interface_cast():
    # Value-type defaults are untouched; only user-defined (Capitalised) type
    # tokens gain the interface/contract cast.
    assert _default_value("uint256") == "0"
    assert _default_value("int256") == "0"
    assert _default_value("address") == "actor"
    assert _default_value("bool") == "true"
    assert _default_value("IOracle") == "IOracle(address(0))"


# -- address / bool params are fuzzed, not pinned (#1144) --------------------

_ACTOR_BOOL_SOURCE = """\
contract Token {
    function transfer(address to, uint256 amt) external {}
    function setApproval(address spender, bool ok) external {}
}
"""


def test_address_and_bool_params_are_fuzzed_not_pinned():
    # Non-uint params used to be pinned to constants: every address arg was the
    # pranked caller (`actor`) and every bool was `true`, so cross-actor states
    # (A -> B: approve/transfer/liquidate) and the false branch of a bool-gated
    # path were unreachable, defeating the multi-actor design. The handler must
    # now expose them as fuzzed inputs. (#1144)
    eps = extract_entry_points(_ACTOR_BOOL_SOURCE)
    h = generate_handler("Token", "src/Token.sol", eps)

    # address param -> drawn from the shared actor set via its own fuzzed seed,
    # never pinned to the pranked caller.
    assert "uint256 p0Seed" in h
    assert (
        "try target.transfer(actors[p0Seed % actors.length], p1) {} catch {}" in h
    )
    assert "transfer(actor," not in h

    # bool param -> a fuzzed handler input, never pinned to `true`.
    assert "bool p1" in h
    assert (
        "try target.setApproval(actors[p0Seed % actors.length], p1) {} catch {}"
        in h
    )
    assert "setApproval(actor, true)" not in h


# -- ghost accumulators for conservation invariants (#1142) ------------------

_GHOST_SOURCE = """\
contract Vault {
    function deposit(uint256 assets, address to) external {}
    function withdraw(uint256 assets, address to, address owner) external {}
    function unstake(uint256 shares) external {}
    function depositAll() external {}
    function setFee(uint256 bps) external {}
}
"""


def test_handler_emits_and_updates_ghost_accumulators():
    # doc 5.3 §3.2 mandates ghost variables — protocol-untracked running totals
    # (sum of deposits / withdrawals) — so conservation invariants have
    # something to assert against. The handler used to emit none, so only
    # getter-relational library invariants were checkable. It must now declare
    # the accumulators and bump them on each successful value-flow call. (#1142)
    eps = extract_entry_points(_GHOST_SOURCE)
    h = generate_handler("Vault", "src/Vault.sol", eps)

    # declared, and public so the suite can read handler.ghost_sumDeposits().
    assert "uint256 public ghost_sumDeposits;" in h
    assert "uint256 public ghost_sumWithdrawals;" in h

    # deposit (inflow) accumulates its bounded amount, inside the try success
    # block so a reverted call does not count toward the total.
    assert (
        "try target.deposit(p0, actors[p1Seed % actors.length]) "
        "{ ghost_sumDeposits += p0; } catch {}" in h
    )

    # withdraw (outflow) accumulates into the withdrawals ghost.
    assert (
        "try target.withdraw(p0, actors[p1Seed % actors.length], "
        "actors[p2Seed % actors.length]) { ghost_sumWithdrawals += p0; } catch {}"
        in h
    )

    # "unstake" contains "stake" (an inflow keyword) but is an outflow: it must
    # bump withdrawals, never deposits.
    assert "try target.unstake(p0) { ghost_sumWithdrawals += p0; } catch {}" in h

    # a value-flow name with no fuzzed uint amount has nothing to accumulate:
    # the success block stays empty, no spurious ghost update.
    assert "try target.depositAll() {} catch {}" in h

    # a non-value-flow handler that does take a uint is not treated as a flow.
    assert "try target.setFee(p0) {} catch {}" in h


# -- the ghosts are actually asserted against (#2338) ------------------------

_CONSERVATION_SOURCE = """\
contract Vault {
    function totalAssets() public view returns (uint256) {}
    function deposit(uint256 assets, address to) external {}
    function withdraw(uint256 assets, address to, address owner) external {}
}
"""


def test_ghost_accumulators_are_read_by_a_conservation_invariant(tmp_path):
    # The handler declared and bumped ghost_sumDeposits / ghost_sumWithdrawals
    # "so conservation invariants have something to compare against", but no
    # generated invariant ever mentioned either accumulator — the promised
    # conservation check did not exist, and a protocol that credits a depositor
    # without receiving the assets passed the campaign clean. (#2338)
    eps = extract_entry_points(_CONSERVATION_SOURCE)
    invs = ghost_invariants(eps, _CONSERVATION_SOURCE, "Vault")
    assert [i.id for i in invs] == ["ghost_value_conservation"]
    assert invs[0].expression == (
        "handler.ghost_sumDeposits() <= target.totalAssets() "
        "+ handler.ghost_sumWithdrawals()"
    )

    # and it reaches the emitted suite and the manifest, not just the helper.
    manifest = write_harness(
        tmp_path, "Vault", "src/Vault.sol", eps, [],
        source_text=_CONSERVATION_SOURCE)
    assert "ghost_value_conservation" in manifest["invariants"]
    # asserted under the fuzzer, not a prose stub.
    assert "ghost_value_conservation" in manifest["machineChecked"]
    suite = (tmp_path / "test/audit-core/Invariants.t.sol").read_text()
    assert "handler.ghost_sumDeposits()" in suite
    assert "handler.ghost_sumWithdrawals()" in suite


def test_share_denominated_flow_is_priced_in_assets_before_the_call():
    # ERC-4626 splits its quartet by unit: deposit/withdraw take assets,
    # mint/redeem take shares. Accumulating a raw share count into the same
    # running total as an asset amount makes the total meaningless, so a
    # share-denominated flow is converted first — and the probe is emitted
    # BEFORE vm.prank, which applies to the very next call and would otherwise
    # be consumed by the probe instead of the driven call. (#2338)
    src = """\
contract Vault {
    function totalAssets() public view returns (uint256) {}
    function convertToAssets(uint256 shares) public view returns (uint256) {}
    function deposit(uint256 assets) external {}
    function redeem(uint256 shares) external {}
}
"""
    h = generate_handler("Vault", "src/Vault.sol", extract_entry_points(src),
                         source_text=src)
    assert (
        "uint256 _ghostAssets;\n"
        "        try target.convertToAssets(p0) returns (uint256 _a) "
        "{ _ghostAssets = _a; } catch { return; }\n"
        "        vm.prank(actor);\n"
        "        try target.redeem(p0) { ghost_sumWithdrawals += _ghostAssets; } "
        "catch {}" in h
    )
    # the asset-denominated side is accumulated directly, no conversion.
    assert "try target.deposit(p0) { ghost_sumDeposits += p0; } catch {}" in h
    # both flows are credited in assets, so the conservation bound is emitted.
    assert [i.id for i in ghost_invariants(
        extract_entry_points(src), src, "Vault")] == ["ghost_value_conservation"]


def test_conservation_invariant_withheld_when_a_value_flow_is_uncredited():
    # An outflow that never reaches ghost_sumWithdrawals drains assets without
    # raising the right-hand side, so the bound would fail on a *correct*
    # protocol. Withholding beats emitting a generated false alarm. (#2338)
    no_amount = """\
contract V {
    function totalAssets() public view returns (uint256) {}
    function deposit(uint256 a) external {}
    function withdrawAll() external {}
}
"""
    assert ghost_invariants(extract_entry_points(no_amount), no_amount, "V") == []

    # shares with no converter to price them: same situation.
    no_converter = """\
contract V {
    function totalAssets() public view returns (uint256) {}
    function deposit(uint256 a) external {}
    function redeem(uint256 s) external {}
}
"""
    assert ghost_invariants(
        extract_entry_points(no_converter), no_converter, "V") == []


def test_conservation_invariant_needs_a_real_asset_total_and_a_real_inflow():
    # No asset-total getter on the deploy target => nothing to compare against.
    # `totalAssets` declared only on a sibling interface, or as an internal
    # member, must not produce an uncompilable `target.totalAssets()`.
    sibling = """\
interface IV { function totalAssets() external view returns (uint256); }
contract V { function deposit(uint256 a) external {} }
"""
    assert ghost_invariants(extract_entry_points(sibling, "V"), sibling, "V") == []

    internal = """\
contract V {
    uint256 internal totalAssets;
    function deposit(uint256 a) external {}
}
"""
    assert ghost_invariants(
        extract_entry_points(internal), internal, "V") == []

    # Outflows only: the left-hand side is a constant 0, a vacuous PASS that
    # would still be counted as machine-checked.
    outflow_only = """\
contract V {
    function totalAssets() public view returns (uint256) {}
    function withdraw(uint256 a) external {}
}
"""
    assert ghost_invariants(
        extract_entry_points(outflow_only), outflow_only, "V") == []


# -- Phase 5 review #1801 regressions ----------------------------------------


def test_sub256_uint_param_is_cast_after_bound():
    # High: `bound()` returns uint256; assigning it straight back into a narrower
    # `uintN p` is an illegal implicit narrowing that fails the whole handler
    # build. A sub-256 uint must be cast to its declared width; uint256/uint stay
    # uncast. (#1801)
    h = generate_handler(
        "C", "src/C.sol", [EntryPoint("f", ("uint128", "uint256"), "nonpayable")])
    assert "p0 = uint128(bound(p0, 0, 1e24));" in h
    # the uint256 sibling is not needlessly wrapped
    assert "p1 = bound(p1, 0, 1e24);" in h
    assert "uint256(bound(p1" not in h


def test_overloads_get_unique_handler_names_and_selectors():
    # High: overloads share a name, so a naive `h_<name>` collides — a duplicate
    # handler definition and an ambiguous `.selector`. Each overload must get a
    # distinct handler name, while the driven call keeps the real name (Solidity
    # resolves the overload by argument types). (#1801)
    src = """
    contract Vault {
        function deposit(uint256 a) external {}
        function deposit(uint256 a, address to) external {}
    }
    """
    eps = extract_entry_points(src, "Vault")
    assert [(e.name, e.param_types) for e in eps] == [
        ("deposit", ("uint256",)),
        ("deposit", ("uint256", "address")),
    ]
    h = generate_handler("Vault", "src/Vault.sol", eps)
    assert "function h_deposit(" in h
    assert "function h_deposit_1(" in h
    assert h.count("function h_deposit(") == 1  # no duplicate definition
    # the suite wires both distinct selectors
    s = generate_invariants("Vault", "src/Vault.sol", [], eps)
    assert "selectors[0] = Handler.h_deposit.selector;" in s
    assert "selectors[1] = Handler.h_deposit_1.selector;" in s


def test_extraction_is_scoped_to_the_chosen_contract_body():
    # High: un-scoped extraction pulls in interface-only declarations the
    # concrete contract does not implement, producing handlers that call
    # non-existent functions. Scoping to the contract body drops them. (#1801)
    src = """
    interface IExtra { function ghost(uint256 x) external; }
    contract C is IExtra {
        function real(uint256 x) external {}
    }
    """
    scoped = [e.name for e in extract_entry_points(src, "C")]
    assert scoped == ["real"]  # interface-only `ghost` excluded
    # contrast: the un-scoped (legacy) call still sees the interface function,
    # confirming the scoping is what removes it.
    assert "ghost" in [e.name for e in extract_entry_points(src)]


def test_primary_contract_prefers_concrete_over_interface():
    # Medium: `new IVault()` doesn't compile — the deploy target must be the
    # first concrete, instantiable contract, not a leading interface. (#1801)
    assert _primary_contract(
        "interface IVault {} contract Vault is IVault {}", "X") == "Vault"
    assert _primary_contract(
        "library L {} abstract contract A {} contract Impl {}", "X") == "Impl"
    # with no concrete contract it degrades to the first declaration.
    assert _primary_contract("interface IOnly {}", "X") == "IOnly"


def test_enum_and_udvt_params_get_valid_defaults():
    # Medium: a bare `T(address(0))` default is invalid for an enum (needs an
    # integer cast) and a user-defined value type (needs `.wrap`). (#1801)
    src = """
    enum Vote { Yes, No }
    type Price is uint256;
    contract Gov {
        function cast(Vote v) external {}
        function setPrice(Price p) external {}
    }
    """
    eps = extract_entry_points(src, "Gov")
    by_name = {e.name: e for e in eps}
    assert by_name["cast"].enum_params == (0,)
    assert by_name["setPrice"].udvt_params == (0,)
    h = generate_handler("Gov", "src/Gov.sol", eps)
    assert "try target.cast(Vote(0)) {} catch {}" in h
    assert "try target.setPrice(Price.wrap(0)) {} catch {}" in h
    assert "Vote(address(0))" not in h and "Price(address(0))" not in h
    # the context-aware defaults, and the unchanged no-context contract cast.
    assert _default_value("Vote", enums={"Vote"}) == "Vote(0)"
    assert _default_value("Price", udvts={"Price"}) == "Price.wrap(0)"
    assert _default_value("Vote") == "Vote(address(0))"


def test_prose_with_target_word_but_no_member_access_stays_stub():
    # Medium: a description with a comparison operator and the *word* "target"
    # but no real `target.` member access would compile to `assertTrue(<prose>)`.
    # It must stay a reviewer stub instead. (#1801)
    artefact = {"authorization": [
        {"id": "a1", "description": "the admin owns the target >= everyone else"},
    ]}
    s = generate_invariants("V", "s", invariants_from_artefacts(artefact))
    assert "assertTrue(" not in s
    assert "// TODO: encode invariant:" in s
    # a genuine target.member expression is still promoted.
    ok = {"accounting": [{"id": "a2", "description": "target.a() >= target.b()"}]}
    s2 = generate_invariants("V", "s", invariants_from_artefacts(ok))
    assert 'assertTrue(target.a() >= target.b(), "a2");' in s2


def test_invariant_id_with_quote_or_newline_is_escaped():
    # Low: `inv.id` falls back to free-form artefact text; a `"`/`\`/newline in
    # it would break the `assertTrue(expr, "<id>")` label literal. It must be
    # escaped. (#1801)
    s = generate_invariants(
        "V", "s", [Invariant('bad"id\nnext', "target.a() > 0", "d")])
    assert_line = next(ln for ln in s.splitlines() if "assertTrue" in ln)
    # the embedded quote is backslash-escaped and the newline flattened to a
    # space, so the literal stays on one line and closes cleanly.
    assert r'"bad\"id next"' in assert_line
    assert "\n" not in assert_line.rstrip("\n")


def test_constructor_args_emit_todo_marked_deploy():
    # High: `new C()` fails to compile for a constructor that takes arguments, so
    # the deploy passes type-default args under a TODO marker — but they must be
    # setUp-valid. `_default_value("address")` returns the handler-scoped `actor`
    # local, which is undeclared in setUp (`new Vault(actor, 0)` →
    # `Undeclared identifier: actor`); an address ctor arg must be `address(this)`
    # instead. (#1801, #1819)
    src = "contract Vault { constructor(address a, uint256 f) {} function go() external {} }"
    assert _constructor_params(src, "Vault") == ("address", "uint256")
    s = generate_invariants(
        "Vault", "s", [], constructor_params=("address", "uint256"))
    assert "target = new Vault(address(this), 0);" in s
    assert "2-arg constructor" in s  # TODO marker present
    # the broken handler-scoped `actor` local never appears in setUp: the deploy
    # references only in-scope identifiers.
    assert "new Vault(actor" not in s
    assert re.search(r"\bactor\b", _setup_body(s)) is None
    # a no-arg constructor is unchanged.
    assert "target = new Vault();" in generate_invariants("Vault", "s", [])


def test_address_constructor_setup_is_self_consistent():
    # High: an address constructor param used to deploy as `new Vault(actor)` in
    # setUp — but `actor` is a local defined only inside handler functions, so the
    # whole harness failed `forge build` with `Undeclared identifier: actor`. The
    # setUp must be self-consistent, referencing only names in its own scope. (#1819)
    s = generate_invariants("Vault", "s", [], constructor_params=("address",))
    body = _setup_body(s)
    assert "target = new Vault(address(this));" in body
    # no undeclared handler-scoped identifier leaks into setUp
    assert re.search(r"\bactor\b", body) is None


def test_state_changing_fn_with_reviewish_modifier_not_dropped():
    # Low: a substring `"view" in mods` test misclassifies a state-changing
    # function guarded by a modifier like `reviewGated` (or named `preview*`) as
    # a view and silently drops it from the fuzz set. Whole-token matching keeps
    # it. (#1801)
    src = """
    contract C {
        function act(uint256 a) external reviewGated {}
        function previewThing(uint256 a) public returns (uint256) {}
        function realView() external view returns (uint256) {}
    }
    """
    muts = {e.name: e.mutability for e in extract_entry_points(src, "C")}
    assert muts["act"] == "nonpayable"
    assert muts["previewThing"] == "nonpayable"
    assert muts["realView"] == "view"  # a genuine view is still detected
    h = generate_handler("C", "src/C.sol", extract_entry_points(src, "C"))
    assert "function h_act(" in h  # not dropped from the fuzz set
    assert "h_realView" not in h  # the real view stays excluded


# ── struct qualification + phantom-violation filtering ─────────────────────

from audit_core.phases.p5_dynamic_analysis.invariant_harness import (  # noqa: E402
    _importable_names,
    _inherited_types,
    _qualify,
    _to_unimplemented_runs,
    _to_violations,
)

_INHERITED_STRUCT_SRC = '''\
// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ICaliber} from "../interfaces/ICaliber.sol";
import {ISwapModule} from "../interfaces/ISwapModule.sol";

contract Caliber is ICaliber {
    function accountForPositionBatch(Instruction[] calldata i, uint256[] calldata g) external {}
}
'''


class TestQualifyArraySuffix:
    """`Instruction[]` must become `Target.Instruction[]`; the []-suffixed token
    is absent from `nested`, so the suffix has to be carried through."""

    def test_array_of_nested_type_is_qualified(self):
        assert _qualify("Instruction[]", "Caliber", frozenset({"Instruction"})) \
            == "Caliber.Instruction[]"

    def test_nested_arrays(self):
        assert _qualify("Instruction[][]", "Caliber", frozenset({"Instruction"})) \
            == "Caliber.Instruction[][]"

    def test_scalar_still_qualified(self):
        assert _qualify("Instruction", "Caliber", frozenset({"Instruction"})) \
            == "Caliber.Instruction"

    def test_unknown_type_untouched(self):
        assert _qualify("uint256[]", "Caliber", frozenset({"Instruction"})) == "uint256[]"


class TestInheritedTypesFromAnotherFile:
    """A struct declared in an inherited interface in ANOTHER file was emitted
    bare and failed to compile with `Identifier not found`."""

    def test_inherited_struct_is_qualified(self):
        out = _inherited_types(_INHERITED_STRUCT_SRC, "Caliber", frozenset({"Instruction"}))
        assert "Instruction" in out

    def test_explicitly_imported_symbol_is_not_qualified(self):
        out = _inherited_types(_INHERITED_STRUCT_SRC, "Caliber", frozenset({"ICaliber"}))
        assert "ICaliber" not in out

    def test_already_qualified_type_is_left_alone(self):
        out = _inherited_types(
            _INHERITED_STRUCT_SRC, "Caliber", frozenset({"ISwapModule.SwapOrder"}))
        assert out == frozenset()

    def test_importable_names_parses_aliases(self):
        assert "Bar" in _importable_names('import {Foo as Bar} from "./X.sol";')


class TestUnimplementedStubsAreNotViolations:
    """Every parsed forge failure became a high-severity violation, so a suite of
    `revert("... not implemented")` stubs reported one fabricated High per stub —
    17 against a true count of 0 on a real target."""

    FAILURES = [
        {"name": "invariant_acc_custody",
         "reason": "invariant acc-custody not implemented - encode the expression above"},
        {"name": "invariant_real", "reason": "assertion failed: 1 != 2"},
    ]

    def test_stub_is_excluded_from_violations(self):
        assert [v["property"] for v in _to_violations(self.FAILURES)] == ["invariant_real"]

    def test_real_failure_still_reported_high(self):
        v = _to_violations(self.FAILURES)[0]
        assert v["severity"] == "high" and v["tool"] == "forge"

    def test_stub_recorded_as_undecided_run(self):
        runs = _to_unimplemented_runs(self.FAILURES)
        assert [r["property"] for r in runs] == ["invariant_acc_custody"]
        assert runs[0]["result"] == "unimplemented"

    def test_all_stubs_yields_no_violations(self):
        only_stubs = [self.FAILURES[0]]
        assert _to_violations(only_stubs) == []


# ── family-gap detection: a suite that asserts nothing (#3268) ─────────────

from audit_core.phases.p5_dynamic_analysis.invariant_harness import (  # noqa: E402
    fold_into_test_workspace,
)

_PM_SRC = '''\
pragma solidity 0.8.28;
contract C {
    function poke(uint256 x) external {}
    function total() external view returns (uint256) {}
}
'''


def _write(tmp_path, invariants):
    return write_harness(
        tmp_path, "C", "src/C.sol",
        [EntryPoint(name="poke", param_types=("uint256",), mutability="nonpayable")],
        invariants, source_text=_PM_SRC, seed_ghosts=False,
    )


class TestFamilyGapDetection:
    """A suite whose invariants are ALL prose-only stubs asserts nothing, yet the
    manifest reported `status: generated` with a populated invariant list — so a
    campaign that checked zero properties looked exactly like one that checked
    every property. That is the shape a missing protocol family takes."""

    def test_all_stubs_flags_the_gap(self, tmp_path):
        m = _write(tmp_path, [Invariant("only_prose", "", "no expression")])
        assert m["familyGapSuspected"] is True
        assert m["encodableInvariants"] == 0
        assert m["derivedInvariants"] == 1
        assert m["status"] == "degraded"
        assert "asserts NOTHING" in m["familyGapReason"]

    def test_one_real_assertion_clears_the_gap(self, tmp_path):
        m = _write(tmp_path, [
            Invariant("only_prose", "", "no expression"),
            Invariant("real", "target.total() >= 0", "checkable"),
        ])
        assert m["familyGapSuspected"] is False
        assert m["encodableInvariants"] == 1
        assert m["derivedInvariants"] == 2
        assert m["status"] == "generated"
        assert m["familyGapReason"] == ""

    def test_no_invariants_at_all_is_not_a_family_gap(self, tmp_path):
        """Nothing derived is a different condition from nothing encodable."""
        m = _write(tmp_path, [])
        assert m["familyGapSuspected"] is False

    def test_workspace_carries_the_gap_and_the_degraded_status(self, tmp_path):
        """`status` was hardcoded to 'generated' when folding, which overwrote a
        degraded manifest and advertised a healthy harness."""
        m = _write(tmp_path, [Invariant("only_prose", "", "no expression")])
        ws = fold_into_test_workspace(None, m)
        s = ws["handlerScaffolds"][-1]
        assert s["status"] == "degraded"
        assert s["familyGapSuspected"] is True
        assert s["encodableInvariants"] == 0
        assert s["derivedInvariants"] == 1


class TestFamilyGapMinorityThreshold:
    """``encodable == 0`` let one trivial property mask a near-total gap: a real
    run derived 7 invariants, encoded 1 (an ERC20 balance<=supply
    near-tautology), emitted 6 reverting stubs — and still reported
    familyGapSuspected=false / status "generated"."""

    def test_one_of_seven_is_flagged(self, tmp_path):
        invs = [Invariant("real", "target.total() >= 0", "checkable")] + [
            Invariant(f"prose_{i}", "", "no expression") for i in range(6)
        ]
        m = _write(tmp_path, invs)
        assert m["familyGapSuspected"] is True
        assert m["status"] == "degraded"
        assert "1 of 7" in m["familyGapReason"]
        assert "almost nothing" in m["familyGapReason"]

    def test_half_encoded_is_not_flagged(self, tmp_path):
        m = _write(tmp_path, [
            Invariant("a", "target.total() >= 0", "checkable"),
            Invariant("b", "", "no expression"),
        ])
        assert m["familyGapSuspected"] is False

    def test_none_encoded_still_says_NOTHING(self, tmp_path):
        m = _write(tmp_path, [Invariant("a", "", "no expression")])
        assert m["familyGapSuspected"] is True
        assert "NOTHING" in m["familyGapReason"]


# ── a derived expression must compile against the target (#3301) ───────────

class TestDemoteUncompilableInvariants:
    """`_is_machine_checked` accepted any non-empty expression string.

    `invariant_library` validates its own templates against the target's real
    getters (#1803 / #2315), but a **p2-derived** invariant carries a hard-coded
    expression that was never checked against the target at all. So `acc-3`'s
    ERC-4626 expression was emitted onto an `ATokenYieldSource` implementing none
    of it, and `forge build` failed with *Member "convertToAssets" not found*.
    Because the generated files land inside the target's own `test` tree, that
    broke the build for the whole repository — and `gen_invariants` still
    reported `encodableInvariants: 1` when the true figure was 0.
    """

    ATOKEN_SRC = (
        "pragma solidity 0.6.12;\n"
        "contract ATokenYieldSource is ERC20Upgradeable, IProtocolYieldSource, "
        "AssetManager, ReentrancyGuardUpgradeable {\n"
        "  function supplyTokenTo(uint256 a, address to) external {}\n"
        "}\n"
    )
    ACC3 = "target.convertToAssets(target.totalSupply()) <= target.totalAssets()"

    def _write(self, tmp_path, invariants):
        return write_harness(
            tmp_path, "ATokenYieldSource", "contracts/X.sol", [], invariants,
            source_text=self.ATOKEN_SRC, seed_ghosts=False,
        )

    def test_uncompilable_expression_is_demoted_not_asserted(self, tmp_path) -> None:
        m = self._write(tmp_path, [Invariant("acc-3", self.ACC3, "share solvency")])

        assert m["encodableInvariants"] == 0
        assert m["machineChecked"] == []
        assert m["descriptiveOnly"] == ["acc-3"]
        suite = (tmp_path / "test" / "audit-core" / "Invariants.t.sol").read_text()
        assert "assertTrue(target.convertToAssets" not in suite

    def test_the_demotion_is_reported_not_silent(self, tmp_path) -> None:
        """A demoted property must stay distinguishable from a never-derived one."""
        m = self._write(tmp_path, [Invariant("acc-3", self.ACC3, "share solvency")])

        [dm] = m["demotedInvariants"]
        assert dm["id"] == "acc-3"
        assert dm["missingMembers"] == ["convertToAssets", "totalAssets"]
        assert dm["expression"] == self.ACC3
        assert "does not expose" in dm["reason"]

    def test_an_inherited_getter_stays_encodable(self, tmp_path) -> None:
        """`totalSupply`/`balanceOf` come from ERC20Upgradeable and must survive.

        `_exposes_getter` is body-scoped so they look absent, and
        `invariant_library._NON_TOKEN_BASE_RE` excludes anything ending
        `Upgradeable` — so a per-*contract* inheritance check would demote a
        genuinely encodable property, trading one silent wrongness for another.
        """
        m = self._write(tmp_path, [
            Invariant("erc20-supply",
                      "target.balanceOf(address(0)) <= target.totalSupply()",
                      "inherited from ERC20Upgradeable"),
        ])
        assert m["machineChecked"] == ["erc20-supply"]
        assert m["demotedInvariants"] == []
        suite = (tmp_path / "test" / "audit-core" / "Invariants.t.sol").read_text()
        assert "assertTrue(target.balanceOf(address(0)) <= target.totalSupply()" in suite

    def test_mixed_set_keeps_the_good_one(self, tmp_path) -> None:
        m = self._write(tmp_path, [
            Invariant("acc-3", self.ACC3, "share solvency"),
            Invariant("erc20-supply",
                      "target.balanceOf(address(0)) <= target.totalSupply()", "ok"),
        ])
        assert m["encodableInvariants"] == 1
        assert m["machineChecked"] == ["erc20-supply"]
        assert [d["id"] for d in m["demotedInvariants"]] == ["acc-3"]

    def test_prose_only_invariants_are_untouched(self, tmp_path) -> None:
        m = self._write(tmp_path, [Invariant("acc-1", "", "prose only")])
        assert m["demotedInvariants"] == []
        assert m["descriptiveOnly"] == ["acc-1"]

    def test_absent_source_text_demotes_nothing(self, tmp_path) -> None:
        """With nothing to check against, refusing to encode would drop everything."""
        m = write_harness(
            tmp_path, "Whatever", "contracts/X.sol", [],
            [Invariant("acc-3", self.ACC3, "share solvency")],
            source_text="", seed_ghosts=False,
        )
        assert m["demotedInvariants"] == []
        assert m["machineChecked"] == ["acc-3"]

    def test_a_real_erc4626_target_keeps_its_expression(self, tmp_path) -> None:
        """The common `contract MyVault is ERC4626` shape must still encode."""
        src = ("pragma solidity 0.8.20;\n"
               "contract MyVault is ERC4626 {\n"
               "  function deposit(uint256 a, address to) external {}\n"
               "}\n")
        m = write_harness(
            tmp_path, "MyVault", "contracts/V.sol", [],
            [Invariant("acc-3", self.ACC3, "share solvency")],
            source_text=src, seed_ghosts=False,
        )
        assert m["machineChecked"] == ["acc-3"]
        assert m["demotedInvariants"] == []


# ── #3654: the shared formal reader blanked every statement sequence ────────


def test_statement_sequence_expression_survives_the_formal_reader():
    """`invariants_from_artefacts` is the single entry point for certora_prep,
    scribble_arm, halmos_check and formal_verify, and it re-gated every
    expression through `_looks_checkable`, which requires the WHOLE string to be
    one boolean expression. Every expression p5 asks anyone to author is a
    statement sequence -- that is the format `invariant_suite` consumes -- so 63
    of 64 authored expressions were deleted and all three formal backends
    reported "no machine-checkable expression was available" about properties
    that had been written. (#3654)"""
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
        invariants_from_artefacts,
    )

    data = {"invariants": [{
        "id": "INV-001",
        "expression": ("vm.prank(alice); target.stake(1); "
                       "assertEq(target.staked(alice), 1);"),
        "description": "stake credits the staker",
    }]}
    inv, = invariants_from_artefacts(data)
    assert inv.expression


def test_a_plain_boolean_expression_still_survives():
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
        invariants_from_artefacts,
    )

    data = {"invariants": [{
        "id": "INV-002",
        "expression": "target.totalAssets() >= target.totalDebt()",
        "description": "solvent",
    }]}
    inv, = invariants_from_artefacts(data)
    assert inv.expression == "target.totalAssets() >= target.totalDebt()"


def test_prose_is_still_blanked():
    """Loosening the gate must not reintroduce #2243: free-form prose that
    merely contains a semicolon and the word target is not an expression, and
    asserting it verbatim is a ParserError that takes the whole suite out."""
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
        invariants_from_artefacts,
    )

    data = {"invariants": [{
        "id": "INV-003",
        "expression": ("At all times target.totalAssets() must cover debt; "
                       "see docs section 4: solvency."),
        "description": "solvency prose",
    }]}
    inv, = invariants_from_artefacts(data)
    assert inv.expression == ""


def test_a_statement_sequence_needs_an_assertion_and_a_target_access():
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
        _is_statement_sequence,
    )

    assert _is_statement_sequence(
        "vm.prank(a); target.f(); assertEq(target.g(), 1);")
    # setup only, no assertion
    assert not _is_statement_sequence("vm.prank(a); target.f();")
    # an assertion about nothing in the target
    assert not _is_statement_sequence("assertEq(1, 1);")
    # unbalanced
    assert not _is_statement_sequence("assertEq(target.g(, 1);")


class TestSelectTargetContract3721:
    """The selector ranks a file's contracts instead of resolving to one.

    #3721: every generator (certora / halmos / scribble) resolved a file to
    `_primary_contract`'s single pick and compared the caller's target against
    THAT, so no contract but the file's first concrete declaration was
    reachable. On a flattened source the first declaration is a vendored
    `Context` shim with zero entry points.
    """

    FLAT = """
pragma solidity ^0.6.0;
contract Context {
    function _msgSender() internal view returns (address) { return msg.sender; }
}
contract Base is Context {
    function send(address to, uint256 amount) public {}
    function approve(address to, uint256 amount) public {}
    function transferFrom(address a, address b, uint256 c) public {}
}
contract MyToken is Base {
    function lock(uint256 amount) public {}
    function unlock(uint256 amount) public {}
    function totalSupply() public view returns (uint256) {}
}
"""

    def _sources(self):
        return [("contracts/flat.sol", self.FLAT)]

    def test_named_contract_is_found_past_the_first_declaration(self):
        sel = select_target_contract(self._sources(), "MyToken")
        assert sel is not None
        assert sel[2] == "MyToken"
        assert {e.name for e in sel[3]} == {"lock", "unlock", "totalSupply"}

    def test_auto_pick_skips_a_base_a_sibling_inherits(self):
        # `Base` has more state-changing entry points, but `MyToken` inherits
        # it in the same file, so the derived contract carries that surface.
        sel = select_target_contract(self._sources(), None)
        assert sel is not None and sel[2] == "MyToken"

    def test_a_contract_that_is_not_declared_still_misses(self):
        assert select_target_contract(self._sources(), "Absent") is None

    def test_a_contract_with_no_state_changing_surface_still_misses(self):
        src = "contract Viewer { function peek() public view returns (uint) {} }"
        assert select_target_contract([("V.sol", src)], "Viewer") is None


class TestSelectTargetContractRejectsInterfaces3736:
    """The selector never hands an interface to a prover or a `new`. (#3736)

    #3736: the #3721 rewrite fell back to `_declared_names` for any file with no
    plain `contract`, which re-admitted `interface` / `library` / `abstract
    contract`. The ranking then PREFERRED them: an interface's functions are all
    `external` and none are `view`, so every one scores as state-changing. On
    DeltaPrime (a Diamond) a 31-function facet interface outscored every real
    contract, `certora_prep` wrote a conf verifying `interface IGmxV2Facet`, and
    the prover answered "Contract IGmxV2Facet has no bytecode. It may be caused
    because the contract is abstract" -- the whole formal lane decided zero
    properties.
    """

    IFACE = """
pragma solidity 0.8.17;
interface IGmxV2Facet {
    function depositEthUsdc(uint256 a, uint256 b) external;
    function withdrawEthUsdc(uint256 a, uint256 b) external;
    function depositBtcUsdc(uint256 a, uint256 b) external;
}
"""
    REAL = """
pragma solidity 0.8.17;
contract Pool {
    function deposit(uint256 amount) public {}
    function balanceOf(address who) public view returns (uint256) {}
}
"""

    def _sources(self):
        return [
            ("contracts/interfaces/facets/IGmxV2Facet.sol", self.IFACE),
            ("contracts/Pool.sol", self.REAL),
        ]

    def test_a_busier_interface_does_not_outrank_a_real_contract(self):
        sel = select_target_contract(self._sources(), None)
        assert sel is not None
        assert sel[2] == "Pool"
        assert sel[0] == "contracts/Pool.sol"

    def test_an_interface_only_file_contributes_no_candidate(self):
        assert select_target_contract(
            [("contracts/interfaces/facets/IGmxV2Facet.sol", self.IFACE)],
            None) is None

    def test_an_explicitly_requested_interface_is_refused(self):
        # Naming it does not make it instantiable: the consumers turn `None`
        # into a `skippedReason`, which is the honest answer.
        assert select_target_contract(self._sources(), "IGmxV2Facet") is None

    def test_a_library_or_abstract_contract_is_refused_too(self):
        lib = "library SafeMath { function add(uint a, uint b) external {} }"
        abs_c = ("abstract contract Base {\n"
                 "    function poke(uint256 x) public {}\n}")
        assert select_target_contract([("L.sol", lib)], None) is None
        assert select_target_contract([("B.sol", abs_c)], None) is None
