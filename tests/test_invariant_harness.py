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

from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    EntryPoint,
    Invariant,
    _default_value,
    extract_entry_points,
    generate_handler,
    generate_invariants,
    invariant_coverage,
    invariants_from_artefacts,
    write_harness,
)


def _suite(artefact: dict) -> str:
    invs = invariants_from_artefacts(artefact)
    return generate_invariants("Vault", "src/Vault.sol", invs)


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
