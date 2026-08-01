"""Phase 1 control-plane-scan review regressions (#2780…#3007)."""

from __future__ import annotations

from audit_core.phases.p1_fingerprinting import control_plane_scan as cps


def test_reversed_sender_comparison_is_recognised_as_a_guard():
    # `msg.sender` had to be the FIRST operand, so `require(owner == msg.sender)`
    # read as unguarded and the function was reported an unprotected setter.
    # (#2780)
    assert cps._INLINE_AUTH_PATTERN.search("require(owner == msg.sender);")
    assert cps._INLINE_AUTH_PATTERN.search("if (owner != msg.sender) revert();")
    assert cps._INLINE_AUTH_PATTERN.search("require(msg.sender == owner);")
    assert not cps._INLINE_AUTH_PATTERN.search("uint256 x = 1;")


def test_bare_delay_does_not_fabricate_a_timelock():
    # The generic word `delay` (case-insensitively) matched any contract with a
    # `delay` variable, parameter or comment — fabricating a timelock actor and
    # a timelock trust boundary. (#2785)
    assert not cps.TIMELOCK_PATTERN.search("uint256 public delay;")
    assert not cps.TIMELOCK_PATTERN.search("// a short delay is applied")
    assert cps.TIMELOCK_PATTERN.search("TimelockController public tl;")
    assert cps.TIMELOCK_PATTERN.search("uint256 public MIN_DELAY = 2 days;")


def test_create2_library_form_is_detected():
    # Case-sensitive alternation missed OpenZeppelin's `Create2.deploy(...)` —
    # by far the most common deterministic-deployment form. (#2989)
    assert cps.CREATE2_PATTERN.search("Create2.deploy(0, salt, bytecode);")
    assert cps.CREATE2_PATTERN.search("Create2.computeAddress(salt, hash);")
    assert cps.CREATE2_PATTERN.search("assembly { create2(0, 0, 0, salt) }")


def test_role_constant_with_a_leading_underscore():
    # `_MINTER_ROLE` produced the malformed actor name `-minter`, which then
    # failed every downstream name match. (#2991)
    assert cps._role_to_actor("MINTER_ROLE") == "minter"
    assert cps._role_to_actor("_MINTER_ROLE") == "minter"
    assert cps._role_to_actor("DEFAULT_ADMIN_ROLE") == "default-admin"


def test_enclosing_function_ignores_address_function_call_helpers():
    # A raw `rfind("function")` also matched `Address.functionCall`, so the
    # "enclosing function" was a call expression and the guard search ran over
    # the wrong text. (#2789)
    src = (
        "contract V {\n"
        "    function withdraw() external {\n"
        "        require(msg.sender == owner);\n"
        "        Address.functionCall(target, data);\n"
        "        uint256 marker = 1;\n"
        "    }\n"
        "}\n"
    )
    body = cps._enclosing_function_body(src, src.index("marker"))
    assert "require(msg.sender == owner)" in body


def test_internal_setters_are_not_unprotected(tmp_path):
    # An `internal`/`private` setter cannot be reached by any external caller,
    # so "anyone → X — unprotected setter" is a false positive. (#2793)
    f = tmp_path / "V.sol"
    f.write_text(
        "contract V {\n"
        "    function setFeeInternal(uint256 f) internal { fee = f; }\n"
        "    function setFeePrivate(uint256 f) private { fee = f; }\n"
        "    function setFeeOpen(uint256 f) external { fee = f; }\n"
        "}\n"
    )
    res = cps._scan_sol_file(f, "V.sol") if hasattr(cps, "_scan_sol_file") \
        else cps._scan_file(f, "V.sol")
    assert res.unprotected_setters == ["setFeeOpen"]


def test_guards_are_contract_scoped(tmp_path):
    # `guarded_names` was collected file-globally, so a genuinely permissionless
    # setter was skipped whenever any OTHER contract in the file guarded a
    # function of that name. (#2993)
    f = tmp_path / "Two.sol"
    f.write_text(
        "contract Guarded {\n"
        "    function setFee(uint256 f) external onlyOwner { fee = f; }\n"
        "}\n"
        "contract Open {\n"
        "    function setFee(uint256 f) external { fee = f; }\n"
        "}\n"
    )
    res = cps._scan_file(f, "Two.sol")
    assert "setFee" in res.unprotected_setters


def test_scope_actor_with_null_powers_does_not_crash():
    # `list(None)` raises when the key is present with a JSON null — a shape a
    # hand-written scope.json really produces. (#2796)
    actors = cps._build_actors([], [{"name": "owner", "powers": None}])
    assert any(a.name == "owner" for a in actors)


def test_pause_power_is_not_given_to_an_arbitrary_actor():
    # The power used to be appended to `next(iter(actor_map.values()))` — the
    # first actor in insertion order, possibly untrusted or unrelated. (#2801)
    res = cps._FileScanResult(path="V.sol", emergency_functions=["setpaused"])
    actors = cps._build_actors(
        [res], [{"name": "untrustedRelayer", "trustLevel": "untrusted"}])
    by_name = {a.name.lower(): a for a in actors}
    assert not any("pause" in p for p in by_name["untrustedrelayer"].powers)
    assert any("pause" in p for p in by_name["_pauser"].powers)


def test_emergency_fund_movement_is_surfaced():
    # EMERGENCY_PATTERN collects rescue/sweep/recover tokens that no consumer
    # ever read, so an admin drain path was invisible. (#2996)
    res = cps._FileScanResult(
        path="V.sol", emergency_functions=["emergencywithdraw", "rescuetokens"])
    actors = cps._build_actors([res], [])
    assert any("emergency fund movement" in p for a in actors for p in a.powers)
    boundaries = cps._detect_trust_boundaries([res], [])
    assert any("emergency fund movement" in b for b in boundaries)


def test_soroban_panic_pattern_can_match():
    # The trailing `\b` sat after a non-word character, so the pattern could
    # never match and `panics_in_code` was 0 for every Soroban target. (#2811)
    src = 'fn f() { panic!("boom"); let a = x.unwrap(); y.expect("no"); }'
    assert len(cps.SOROBAN_PANIC_PATTERN.findall(src)) == 3


def test_nested_dependency_dirs_are_pruned(tmp_path):
    # lib/node_modules were pruned only at the repo root, so in a monorepo the
    # whole dependency tree was walked and scanned. (#2806)
    for rel in ("src/Vault.sol", "packages/core/node_modules/oz/ERC20.sol",
                "packages/core/lib/forge-std/Test.sol", "src/mocks/Bad.sol"):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("contract X {}\n")
    kept = {str(f.relative_to(tmp_path))
            for f in cps._collect_source_files(tmp_path, tmp_path)}
    assert kept == {"src/Vault.sol"}


def test_source_root_argument_is_honoured(tmp_path):
    # The walk always started at `repo`, so the discovered source root was
    # accepted and ignored. (#3002)
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Vault.sol").write_text("contract V {}\n")
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "Demo.sol").write_text("contract D {}\n")
    kept = {f.name for f in cps._collect_source_files(tmp_path, tmp_path / "src")}
    assert kept == {"Vault.sol"}


def test_file_order_is_deterministic(tmp_path):
    # Raw os.walk order feeds actor_map insertion order, so actors.json came out
    # differently on different machines. (#3004)
    (tmp_path / "src").mkdir()
    for name in ("C.sol", "A.sol", "B.sol"):
        (tmp_path / "src" / name).write_text("contract X {}\n")
    got = [f.name for f in cps._collect_source_files(tmp_path, tmp_path)]
    assert got == sorted(got)


def test_signature_recovery_helpers_are_not_a_fund_movement_power():
    """`recover\\w*` must not turn ECDSA helpers into an `_rescuer` actor.

    The regression: on a contract with no admin whatsoever, EMERGENCY_PATTERN's
    `recover\\w*` branch matched the `internal pure` helpers
    `recoverFulfillSignature` / `recoverCancelSignature` and the prose words
    `recovered` / `recovering` / `recovers`, fabricating an `_rescuer` holding
    "emergency fund movement" — which then propagated into the privilege
    matrix, a trust boundary, and a p2 attack tree. (#3306)
    """
    import audit_core.phases.p1_fingerprinting.control_plane_scan as cps
    res = cps._FileScanResult(
        path="TransactionManager.sol",
        emergency_functions=[
            "recoverfulfillsignature", "recovercancelsignature",
            "recovered", "recovering", "recovers",
        ],
        # what `_scan_file` would collect: the pure helpers are absent, since
        # they are not state-changing.
        state_changing_functions=["prepare", "fulfill", "cancel"],
    )
    actors = cps._build_actors([res], [])
    assert not any(
        "emergency fund movement" in p for a in actors for p in a.powers
    )
    assert not any(a.name == "_rescuer" for a in actors)


def test_real_rescue_function_still_surfaces_when_declared():
    """The #2996 behaviour is preserved for a genuine, declared drain path."""
    import audit_core.phases.p1_fingerprinting.control_plane_scan as cps
    res = cps._FileScanResult(
        path="V.sol",
        emergency_functions=["emergencywithdraw", "rescuetokens"],
        state_changing_functions=["emergencywithdraw", "rescuetokens", "deposit"],
    )
    actors = cps._build_actors([res], [])
    assert any("emergency fund movement" in p for a in actors for p in a.powers)


def test_nested_contracts_lib_is_not_treated_as_a_dependency_root():
    """`contracts/lib/` is target source; only a top-level `lib/` is vendored.

    Matching `lib` at any depth dropped 3 of Connext NXTP's 6 in-scope files
    from every consumer of the shared selector. (#3306)
    """
    import tempfile
    from pathlib import Path

    from audit_core.sol_scope import select_sol_sources
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        (repo / "contracts" / "lib").mkdir(parents=True)
        (repo / "contracts" / "lib" / "LibAsset.sol").write_text("library A {}")
        (repo / "contracts" / "Main.sol").write_text("contract M {}")
        (repo / "lib" / "forge-std").mkdir(parents=True)
        (repo / "lib" / "forge-std" / "Test.sol").write_text("contract T {}")
        sel = select_sol_sources(repo, {})
        assert "contracts/lib/LibAsset.sol" in sel.files
        assert "contracts/Main.sol" in sel.files
        assert not any(f.startswith("lib/") for f in sel.files)


def test_pipeline_generated_trees_are_excluded_even_when_in_scope():
    """audit-output/ and scribble/ hold the pipeline's own copies of the source.

    Both matched an `inScope` entry by substring and were re-scanned as if they
    were the originals, double-reporting every finding. (#3306)
    """
    import tempfile
    from pathlib import Path

    from audit_core.sol_scope import select_sol_sources
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        (repo / "contracts").mkdir()
        (repo / "contracts" / "Main.sol").write_text("contract M {}")
        for gen in ("audit-output/p1_fingerprinting/flattened", "scribble/contracts"):
            (repo / gen).mkdir(parents=True)
            (repo / gen / "Main.sol").write_text("contract M {}")
        sel = select_sol_sources(repo, {"inScope": ["contracts/Main.sol"]})
        assert sel.files == ["contracts/Main.sol"]
        assert any("pipeline-generated" in r for r in sel.excluded.values())
