"""Tests for the Phase-4 surface-sweep consequence enumeration. (#1968)"""

from __future__ import annotations

import json

from audit_core.phases.p4_manual_review.surface_sweep import run_surface_sweep

_VAULT = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Vault {
    mapping(address => uint256) public balance;
    address public owner;

    // attacker-controlled entrypoint with TWO consequences of the same input
    function deposit(bytes calldata extraData, address token) external {
        (address target, uint256 amt) = abi.decode(extraData, (address, uint256));
        balance[msg.sender] += amt;
        IERC20(token).transferFrom(msg.sender, address(this), amt);
        (bool ok,) = target.call(extraData);
        require(ok);
    }

    function setOwner(address newOwner) external onlyOwner {
        owner = newOwner;
    }

    function ping() external {}
}
"""


def _write(tmp_path, body=_VAULT):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Vault.sol").write_text(body)
    return tmp_path


class TestSurfaceSweep:
    def test_enumerates_all_consequences_of_one_input(self, tmp_path):
        r = run_surface_sweep(_write(tmp_path))
        dep = next(e for e in r["entrypoints"] if e["function"] == "deposit")
        kinds = {c["kind"] for c in dep["consequences"]}
        # the SAME attacker input reaches a state write AND an external call AND a
        # value transfer — the under-enumeration gap (#1968) is exactly missing
        # the 2nd/3rd of these.
        assert {"state-write", "external-call"} <= kinds
        assert dep["multiConsequence"] is True

    def test_attacker_controlled_flagged(self, tmp_path):
        r = run_surface_sweep(_write(tmp_path))
        dep = next(e for e in r["entrypoints"] if e["function"] == "deposit")
        assert dep["attackerControlled"] is True
        assert dep["privileged"] is False
        assert "extraData" in dep["params"]

    def test_privileged_entrypoint_flagged(self, tmp_path):
        r = run_surface_sweep(_write(tmp_path))
        so = next(e for e in r["entrypoints"] if e["function"] == "setOwner")
        assert so["privileged"] is True
        assert so["attackerControlled"] is False

    def test_consequenceless_entrypoint_skipped(self, tmp_path):
        r = run_surface_sweep(_write(tmp_path))
        assert all(e["function"] != "ping" for e in r["entrypoints"])

    def test_internal_functions_not_entrypoints(self, tmp_path):
        body = (
            "contract C {\n"
            "  uint256 public fee;\n"
            "  function _credit(uint256 a) internal { fee += a; }\n"
            "}\n"
        )
        r = run_surface_sweep(_write(tmp_path, body))
        assert r["entrypointCount"] == 0

    def test_attacker_multi_ranked_first(self, tmp_path):
        r = run_surface_sweep(_write(tmp_path))
        # deposit (attacker-controlled + multi) must sort before setOwner
        fns = [e["function"] for e in r["entrypoints"]]
        assert fns.index("deposit") < fns.index("setOwner")

    def test_writes_artifact(self, tmp_path):
        out = tmp_path / "out"
        run_surface_sweep(_write(tmp_path), output_dir=out)
        data = json.loads((out / "surface-sweep.json").read_text())
        assert data["status"] == "run"
        assert data["multiConsequenceCount"] >= 1


_FALLBACKS = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Proxy {
    mapping(address => uint256) public balance;
    address public implementation;

    receive() external payable {
        balance[msg.sender] += msg.value;
    }

    fallback() external payable {
        (bool ok,) = implementation.delegatecall(msg.data);
        require(ok);
    }
}
"""


class TestReceiveFallbackEntrypoints:
    """`receive` / `fallback` carry no `function` keyword. (#2401, #2403)"""

    def test_receive_and_fallback_are_entrypoints(self, tmp_path):
        # Solidity >=0.6 forbids the `function` keyword on receive/fallback, so
        # a keyword-only signature pattern yielded neither: a proxy whose whole
        # dispatch surface is its fallback swept as zero entrypoints and the
        # reviewer never saw the delegatecall. (#2401, #2403)
        r = run_surface_sweep(_write(tmp_path, _FALLBACKS))
        fns = {e["function"] for e in r["entrypoints"]}
        assert {"receive", "fallback"} <= fns
        assert r["entrypointCount"] == 2

    def test_fallback_delegatecall_enumerated(self, tmp_path):
        # The fallback's delegatecall is the single most consequential sink a
        # proxy has; it was absent from surface-sweep.json entirely. (#2401)
        r = run_surface_sweep(_write(tmp_path, _FALLBACKS))
        fb = next(e for e in r["entrypoints"] if e["function"] == "fallback")
        assert "delegatecall" in {c["kind"] for c in fb["consequences"]}
        assert fb["visibility"] == "external"

    def test_fallback_attacker_controlled_without_params(self, tmp_path):
        # receive/fallback declare no parameters, but msg.value / msg.data are
        # attacker input — the `bool(params)` rule would have marked the most
        # reachable entrypoint in the contract as not attacker-controlled and
        # sunk it in the ranking. (#2403)
        r = run_surface_sweep(_write(tmp_path, _FALLBACKS))
        for name in ("receive", "fallback"):
            e = next(x for x in r["entrypoints"] if x["function"] == name)
            assert e["attackerControlled"] is True, name
            assert e["params"] == []

    def test_a_call_to_receive_is_not_a_declaration(self, tmp_path):
        # The keyword-less alternative must not mistake `x.receive(...)` or an
        # internal `_fallback()` helper for an entrypoint declaration. (#2401)
        body = (
            "contract C {\n"
            "  uint256 public fee;\n"
            "  function poke(uint256 a) external {\n"
            "    fee = a;\n"
            "    _fallback();\n"
            "  }\n"
            "  function _fallback() internal { fee = 0; }\n"
            "}\n"
        )
        r = run_surface_sweep(_write(tmp_path, body))
        assert [e["function"] for e in r["entrypoints"]] == ["poke"]


_TYPED = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Yield {
    IStrategy public strategy;
    mapping(uint256 => IStrategy) public strategies;
    uint256 public fee;

    function poke(uint256 amt) external {
        fee = amt;
        IStrategy(address(strategy)).harvest(amt);
    }

    function harvestOne(uint256 i) external {
        strategies[i].harvest(1);
    }

    function harvestAll(uint256 a) external {
        strategy.harvest(a);
    }
}
"""


class TestTypedExternalCalls:
    """Typed interface calls are external calls too. (#2405)"""

    def test_typed_cast_call_is_a_consequence(self, tmp_path):
        # `_CONSEQUENCES` matched only `.call(` / `.call{` / `.staticcall(`, so
        # `IStrategy(t).harvest(amt)` produced no consequence: `poke` came back
        # single-consequence and dropped out of the multiConsequence rank the
        # sweep exists to surface. (#2405)
        r = run_surface_sweep(_write(tmp_path, _TYPED))
        poke = next(e for e in r["entrypoints"] if e["function"] == "poke")
        assert {"state-write", "external-call"} <= {
            c["kind"] for c in poke["consequences"]}
        assert poke["multiConsequence"] is True

    def test_typed_call_only_entrypoint_is_not_dropped(self, tmp_path):
        # An entrypoint whose *only* sink is a typed call was dropped from the
        # sweep altogether — a whole attacker-reachable external call surface
        # invisible to the completeness map. (#2405)
        r = run_surface_sweep(_write(tmp_path, _TYPED))
        fns = {e["function"] for e in r["entrypoints"]}
        assert {"harvestOne", "harvestAll"} <= fns

    def test_internal_library_call_is_not_an_external_call(self, tmp_path):
        # The receiver-qualified pattern must stay gated on a contract-typed
        # receiver: `a.mul(b)` (using SafeMath) and `set.add(x)` (using
        # EnumerableSet) are internal, and a fabricated external call costs the
        # reviewer what a missed one does. (#2405)
        body = (
            "contract L {\n"
            "  using SafeMath for uint256;\n"
            "  using EnumerableSet for EnumerableSet.AddressSet;\n"
            "  EnumerableSet.AddressSet private members;\n"
            "  uint256 public fee;\n"
            "  function bump(uint256 a) external {\n"
            "    fee = a.mul(2);\n"
            "    members.add(msg.sender);\n"
            "  }\n"
            "}\n"
        )
        r = run_surface_sweep(_write(tmp_path, body))
        bump = next(e for e in r["entrypoints"] if e["function"] == "bump")
        assert {c["kind"] for c in bump["consequences"]} == {"state-write"}


_LINES = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Vault {
    mapping(address => uint256) public balance;

    function withdraw(uint256 amt) external {
        balance[msg.sender] -= amt;
        (bool ok,) = msg.sender.call{value: amt}("");
        require(ok);
    }
}
"""


class TestConsequenceLineIsAbsolute:
    """`consequences[].line` is a file line, like its sibling. (#2407, #2409)"""

    def test_consequence_lines_are_absolute_file_lines(self, tmp_path):
        # `consequences[].line` was a 0-based newline count relative to the
        # function body while the adjacent `EntrypointSweep.line` is a 1-based
        # file line, so joining `file` + `consequences[].line` landed the
        # reviewer in unrelated code near the top of the file. (#2407, #2409)
        r = run_surface_sweep(_write(tmp_path, _LINES))
        wd = next(e for e in r["entrypoints"] if e["function"] == "withdraw")
        assert wd["line"] == 7
        src = _LINES.splitlines()
        by_kind = {c["kind"]: c["line"] for c in wd["consequences"]}
        assert by_kind["state-write"] == 8
        assert by_kind["value-transfer"] == 9
        # each reported line really contains the statement it points at
        for c in wd["consequences"]:
            assert c["snippet"].split("(")[0] in src[c["line"] - 1]

    def test_no_consequence_precedes_its_declaration(self, tmp_path):
        # A body-relative offset is always smaller than the declaration line;
        # an absolute one never is. (#2409)
        r = run_surface_sweep(_write(tmp_path))
        for e in r["entrypoints"]:
            for c in e["consequences"]:
                assert c["line"] >= e["line"], (e["function"], c)


_GUARDS = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Guards {
    error NotOwner();
    struct Pos { address owner; uint256 amt; }

    address public owner;
    uint256 public fee;
    mapping(uint256 => Pos) public positions;

    function setFee(uint256 newFee) external {
        if (msg.sender != owner) revert NotOwner();
        fee = newFee;
    }

    function setFeeBraced(uint256 newFee) external {
        if (msg.sender != owner) {
            revert NotOwner();
        }
        fee = newFee;
    }

    function sweep(address to) public requiresAuth {
        payable(to).transfer(address(this).balance);
    }

    function drain(address to) external restricted {
        payable(to).transfer(1);
    }

    function withdrawPosition(uint256 id, address to) external {
        require(msg.sender == positions[id].owner, "not yours");
        positions[id].amt = 0;
        payable(to).transfer(1);
    }

    function quote(uint256 a) external returns (uint256 auth) {
        fee = a;
        auth = a;
    }
}
"""


class TestPrivilegeHeuristic:
    """The privileged/attacker-controlled split. (#2459, #2460)"""

    def test_custom_error_guard_is_privileged(self, tmp_path):
        # Neither guard pattern covered the 0.8.4+ `if (msg.sender != owner)
        # revert NotOwner();` spelling, so an owner-only setter came back
        # `attackerControlled` and outranked the permissionless entrypoints the
        # ranking exists to surface. (#2459)
        r = run_surface_sweep(_write(tmp_path, _GUARDS))
        for name in ("setFee", "setFeeBraced"):
            e = next(x for x in r["entrypoints"] if x["function"] == name)
            assert e["privileged"] is True, name
            assert e["attackerControlled"] is False, name

    def test_non_only_auth_modifiers_are_privileged(self, tmp_path):
        # Privilege detection recognised only `only[A-Z]*` / `onlyRole(`, so
        # Solmate's `requiresAuth` and a project-local `restricted` guard left
        # admin-only entrypoints `privileged=False, attackerControlled=True`.
        # `sweep` is also the suite's only `public`-visibility fixture.
        # (#2459, #2460)
        r = run_surface_sweep(_write(tmp_path, _GUARDS))
        sweep = next(e for e in r["entrypoints"] if e["function"] == "sweep")
        assert sweep["visibility"] == "public"
        assert sweep["privileged"] is True
        assert sweep["attackerControlled"] is False
        drain = next(e for e in r["entrypoints"] if e["function"] == "drain")
        assert drain["privileged"] is True
        assert drain["attackerControlled"] is False

    def test_per_record_owner_check_is_not_privileged(self, tmp_path):
        # `require(msg.sender == positions[id].owner)` gates nothing at the
        # protocol level — every caller passes it for their own record — but the
        # bare `require(msg.sender` pattern read it as an access check and
        # demoted a permissionless value-moving entrypoint out of rank 0.
        # (#2459)
        r = run_surface_sweep(_write(tmp_path, _GUARDS))
        wp = next(
            e for e in r["entrypoints"] if e["function"] == "withdrawPosition")
        assert wp["privileged"] is False
        assert wp["attackerControlled"] is True

    def test_return_parameter_named_auth_is_not_a_guard(self, tmp_path):
        # The signature tail includes `returns (...)`, so broadening the
        # modifier vocabulary to DSAuth's `auth` must not let a return
        # parameter named `auth` silently mark an entrypoint privileged.
        # (#2460)
        r = run_surface_sweep(_write(tmp_path, _GUARDS))
        q = next(e for e in r["entrypoints"] if e["function"] == "quote")
        assert q["privileged"] is False
        assert q["attackerControlled"] is True

    def test_permissionless_entrypoint_outranks_the_guarded_ones(self, tmp_path):
        # With both misfires fixed, the genuinely permissionless entrypoint
        # sorts above the admin-only ones again. (#2459, #2460)
        r = run_surface_sweep(_write(tmp_path, _GUARDS))
        fns = [e["function"] for e in r["entrypoints"]]
        assert fns.index("withdrawPosition") < fns.index("sweep")
        assert fns.index("withdrawPosition") < fns.index("setFee")


class TestUnnamedParameters:
    """A parameter's type is not its name. (#2461)"""

    def test_unnamed_param_type_is_not_reported_as_a_name(self, tmp_path):
        # `_param_names` took the last whitespace-separated token as the name,
        # and `"address".isidentifier()` is True, so `f(address, uint256)`
        # presented `address` / `uint256` to the reviewer as the entrypoint's
        # attacker-controlled variable names. (#2461)
        body = (
            "contract W {\n"
            "  mapping(address => uint256) public balance;\n"
            "  function noNames(address, uint256) external {\n"
            "    balance[msg.sender] = 0;\n"
            "    payable(msg.sender).transfer(1);\n"
            "  }\n"
            "}\n"
        )
        r = run_surface_sweep(_write(tmp_path, body))
        nn = next(e for e in r["entrypoints"] if e["function"] == "noNames")
        assert "address" not in nn["params"]
        assert "uint256" not in nn["params"]
        # the slots survive as placeholders, so the arity still drives the flag
        assert nn["params"] == ["", ""]
        assert nn["attackerControlled"] is True

    def test_unnamed_data_location_is_not_reported_as_a_name(self, tmp_path):
        # Same defect one token over: `bytes calldata` with no name yielded
        # `calldata` as the parameter name. (#2461)
        body = (
            "contract W {\n"
            "  mapping(address => uint256) public balance;\n"
            "  function mixed(bytes calldata, address to) external {\n"
            "    balance[to] = 0;\n"
            "  }\n"
            "}\n"
        )
        r = run_surface_sweep(_write(tmp_path, body))
        mx = next(e for e in r["entrypoints"] if e["function"] == "mixed")
        assert mx["params"] == ["", "to"]


_SCOPED_A = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract InScope {
    uint256 public fee;

    function setFee(uint256 f) external {
        fee = f;
    }
}
"""

_SCOPED_B = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Vendored {
    uint256 public rate;

    function setRate(uint256 r) external {
        rate = r;
    }
}
"""


class TestAccessCheckConsequence:
    """`access-check` is a documented kind — emit it. (#2482)"""

    def test_in_body_guard_is_emitted_as_a_consequence(self, tmp_path):
        # `access-check` was listed as a `SurfaceConsequence.kind` in the module
        # docstring, the MCP tool docstring and models.py, but nothing emitted
        # it: the guard patterns fed only the `privileged` boolean, so the
        # completeness map said an entrypoint was gated without ever saying
        # where the gate is. (#2482)
        r = run_surface_sweep(_write(tmp_path, _GUARDS))
        sf = next(e for e in r["entrypoints"] if e["function"] == "setFee")
        guard = next(
            c for c in sf["consequences"] if c["kind"] == "access-check")
        assert guard["line"] == 13  # the `if (msg.sender != owner)` line
        assert "msg.sender" in guard["snippet"]

    def test_modifier_guard_is_emitted_at_its_declaration_line(self, tmp_path):
        # The guard on `function sweep(...) public requiresAuth` lives in the
        # signature, not the body, so an in-body-only pass reports a privileged
        # entrypoint with no access-check at all. (#2482)
        r = run_surface_sweep(_write(tmp_path, _GUARDS))
        sw = next(e for e in r["entrypoints"] if e["function"] == "sweep")
        guard = next(
            c for c in sw["consequences"] if c["kind"] == "access-check")
        assert guard["line"] == sw["line"]
        assert guard["snippet"] == "requiresAuth"

    def test_guard_does_not_count_as_a_sink(self, tmp_path):
        # A guard is what stops the sinks below it from being reached, not a
        # consequence of its own: counting it would flip every guarded
        # single-sink entrypoint to multiConsequence and lift admin-only
        # functions above the permissionless ones the ranking exists to
        # surface. (#2482)
        r = run_surface_sweep(_write(tmp_path, _GUARDS))
        sf = next(e for e in r["entrypoints"] if e["function"] == "setFee")
        assert sf["multiConsequence"] is False
        fns = [e["function"] for e in r["entrypoints"]]
        assert fns.index("withdrawPosition") < fns.index("setFee")

    def test_guard_only_body_is_still_not_an_entrypoint(self, tmp_path):
        # An entrypoint whose body holds a guard and no sink has nothing to
        # enumerate; emitting the guard must not drag it into the sweep. (#2482)
        body = (
            "contract C {\n"
            "  address public owner;\n"
            "  function noop() external {\n"
            "    require(msg.sender == owner, \"no\");\n"
            "  }\n"
            "}\n"
        )
        r = run_surface_sweep(_write(tmp_path, body))
        assert r["entrypointCount"] == 0

    def test_consequences_are_reported_in_body_order(self, tmp_path):
        # Consequences are collected kind-by-kind; a reviewer reads the body
        # top-to-bottom, and a guard has to read before what it gates. (#2482)
        r = run_surface_sweep(_write(tmp_path, _GUARDS))
        for e in r["entrypoints"]:
            lines = [c["line"] for c in e["consequences"]]
            assert lines == sorted(lines), e["function"]


class TestScopeIsHonoured:
    """`--scope` / p0 scope.json actually narrows the sweep. (#2483)"""

    def _two_files(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "InScope.sol").write_text(_SCOPED_A)
        (tmp_path / "src" / "Vendored.sol").write_text(_SCOPED_B)
        return tmp_path

    def test_in_scope_list_narrows_the_swept_files(self, tmp_path):
        # `run_surface_sweep` declared `scope` and never read it, so the
        # `--scope` flag and the scope.json the MCP wrapper loads were silently
        # ignored — a reviewer got entrypoints from files the engagement had
        # explicitly excluded, presented identically to the in-scope ones.
        # (#2483)
        repo = self._two_files(tmp_path)
        r = run_surface_sweep(repo, scope={"inScope": ["src/InScope.sol"]})
        assert [e["function"] for e in r["entrypoints"]] == ["setFee"]
        assert "scope.json applied: 1 of 2" in r["notes"]

    def test_out_of_scope_list_drops_a_file(self, tmp_path):
        # The exclusion direction of the same defect. (#2483)
        repo = self._two_files(tmp_path)
        r = run_surface_sweep(repo, scope={"outOfScope": ["Vendored.sol"]})
        assert [e["function"] for e in r["entrypoints"]] == ["setFee"]

    def test_no_scope_lists_sweeps_everything(self, tmp_path):
        # An empty / absent scope must not narrow anything, and must not claim
        # a filter it did not apply. (#2483)
        repo = self._two_files(tmp_path)
        r = run_surface_sweep(repo, scope={"engagement": {"client": "acme"}})
        assert {e["function"] for e in r["entrypoints"]} == {"setFee", "setRate"}
        assert "scope.json applied" not in r["notes"]

    def test_explicit_null_scope_lists_degrade(self, tmp_path):
        # scope.json carries `"inScope": null` often enough; an explicit null
        # reaches `.get` as None rather than as an absent key, so the filter has
        # to fall back to "no list" instead of raising. (#2483)
        repo = self._two_files(tmp_path)
        r = run_surface_sweep(
            repo, scope={"inScope": None, "outOfScope": None})
        assert r["entrypointCount"] == 2

    def test_empty_scoped_sweep_says_the_scope_emptied_it(self, tmp_path):
        # "empty ≠ clean": a sweep that found nothing because the scope filter
        # dropped every file must not read like a repo with no entrypoints.
        # (#2483)
        repo = self._two_files(tmp_path)
        r = run_surface_sweep(repo, scope={"inScope": ["src/Nowhere.sol"]})
        assert r["entrypointCount"] == 0
        assert "scope.json applied: 0 of 2" in r["notes"]
