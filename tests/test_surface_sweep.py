"""Tests for the Phase-4 surface-sweep consequence enumeration. (#1968)"""

from __future__ import annotations

import json
import sys

from audit_core.phases.p4_manual_review.surface_sweep import (
    render_markdown,
    run_surface_sweep,
)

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
    # ``parents=True`` so a fixture can live under a nested repo root — the CLI
    # and validate tests keep the target repo and the output dir apart. (#2472)
    (tmp_path / "src").mkdir(parents=True)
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


class TestMarkdownView:
    """`surface-sweep.json` had no Markdown view at all. (#2464, #2484)"""

    def test_renders_the_entrypoint_table_and_every_consequence(self, tmp_path):
        # surface-sweep.json was the only registered p4 artifact with no
        # renderer, so no `.md` sibling was ever written and the CLI had to
        # reject `--markdown`: the reviewer's completeness map existed only as
        # raw JSON. (#2464, #2484)
        r = run_surface_sweep(_write(tmp_path))
        md = render_markdown(r)
        assert md.startswith("# Surface Sweep")
        assert "| Contract | Function | File:line |" in md
        assert "`Vault.deposit`" in md
        # every consequence of the flagship entrypoint, not just a count
        dep = next(e for e in r["entrypoints"] if e["function"] == "deposit")
        for c in dep["consequences"]:
            assert f"**{c['kind']}** L{c['line']}" in md

    def test_multi_consequence_entrypoints_render_first(self, tmp_path):
        # The ordering *is* the signal — the attacker-controlled
        # multi-consequence entrypoints are where a flagship finding most
        # likely left a second consequence unreviewed, so they must head the
        # rendered map even when the JSON was re-serialised out of order.
        # (#2484)
        r = run_surface_sweep(_write(tmp_path))
        r["entrypoints"].sort(key=lambda e: e["function"])  # scramble the rank
        md = render_markdown(r)
        assert md.index("`Vault.deposit`") < md.index("`Vault.setOwner`")

    def test_guards_are_shown_but_not_counted_as_sinks(self, tmp_path):
        # A guard is what stops the sinks below it from being reached; the map
        # has to show *where* the gate is without letting it inflate the sink
        # column an auditor triages on. (#2482, #2484)
        r = run_surface_sweep(_write(tmp_path))
        md = render_markdown(r)
        assert "**access-check**" in md
        row = next(ln for ln in md.splitlines() if "| setOwner |" in ln)
        assert "access-check" not in row

    def test_null_collections_degrade_instead_of_raising(self):
        # An explicit `null` reaches `.get` as None, not as an absent key, so a
        # partial or hand-edited artifact must still render rather than crash
        # the report assembly. (#2464)
        md = render_markdown(
            {"status": "run", "entrypoints": None, "notes": None})
        assert "_None._" in md
        md2 = render_markdown({"entrypoints": [{"function": "f",
                                                "consequences": None}]})
        assert "`.f`" in md2

    def test_skipped_sweep_does_not_render_as_a_clean_one(self):
        # "empty ≠ clean": a sweep that could not run must not render
        # identically to a repo with no attacker-reachable consequences. (#2464)
        md = render_markdown(
            {"status": "skipped", "skippedReason": "no sources found",
             "entrypoints": []})
        assert "**Skipped:** no sources found" in md

    def test_a_pipe_in_a_cell_cannot_shatter_the_table(self, tmp_path):
        # Machine-generated paths and names reach the table verbatim; an
        # unescaped `|` ends the cell and spills extra columns, turning the
        # completeness map into unreadable rows. (#2484)
        md = render_markdown({"entrypoints": [
            {"contract": "C", "function": "f", "file": "src/a|b.sol",
             "line": 3, "consequences": [{"kind": "state-write", "line": 4}]},
        ]})
        row = next(ln for ln in md.splitlines() if ln.startswith("| C |"))
        assert r"a\|b.sol" in row
        # only the seven column separators + the two row edges stay live
        bare = row.replace("\\\\", "").replace("\\|", "")
        assert bare.count("|") == 8


# ── #2472: the branches one _VAULT fixture never reached ─────────────────
# The suite drove a single fixture through `run_surface_sweep` and nothing
# else, leaving the bodyless-declaration skip, the `_contract_at` break, both
# per-line dedup paths, the non-str source guard, the keyword-less
# receive/fallback visibility branch and the renderer's middle rank
# unexecuted — and no CLI, MCP or `validate` coverage at all. (#2472)

_INTERFACE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

interface IRouter {
    function swap(address tokenIn, uint256 amt) external;
}

contract Router {
    mapping(address => uint256) public balance;

    function swap(address tokenIn, uint256 amt) external {
        balance[msg.sender] -= amt;
        IRouter(tokenIn).swap(tokenIn, amt);
    }
}
"""

_TWO_CONTRACTS = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract First {
    mapping(address => uint256) public balance;

    function pull(uint256 a) external {
        balance[msg.sender] -= a;
        payable(msg.sender).transfer(a);
    }
}

contract Second {
    uint256 public fee;

    function push(uint256 a) external {
        fee = a;
        payable(msg.sender).transfer(a);
    }
}
"""

_ONE_LINE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Pay {
    mapping(address => uint256) public balance;
    address public owner;

    function payTwo(address a, address b, uint256 n) external {
        balance[a] -= n; balance[b] -= n; payable(a).transfer(n); payable(b).transfer(n);
    }

    function sweepAll(address to, uint256 n) external onlyOwner onlyRole(ADMIN) {
        owner = to;
        payable(to).transfer(n);
    }

    function bump(uint256 n) external {
        balance[msg.sender] += n;
    }
}
"""

# Pre-0.6 spelling: `fallback()` with a body but no `external` keyword. It is
# still the most reachable entrypoint the contract has. (#2401, #2472)
_KEYWORDLESS_FALLBACK = """// SPDX-License-Identifier: MIT
pragma solidity ^0.5.0;

contract Legacy {
    mapping(address => uint256) public balance;

    fallback() payable {
        balance[msg.sender] += msg.value;
    }
}
"""


class TestDeclarationsWithoutBodies:
    """An interface declaration is not an entrypoint. (#2472)"""

    def test_interface_declaration_is_not_swept(self, tmp_path):
        # `function swap(address,uint256) external;` has no body, so there is
        # nothing to enumerate — reporting it would hand the reviewer a
        # consequence-free row and inflate `entrypointCount`, the number the
        # completeness map is read against.
        r = run_surface_sweep(_write(tmp_path, _INTERFACE))
        assert [(e["contract"], e["function"]) for e in r["entrypoints"]] == [
            ("Router", "swap")]
        assert r["entrypointCount"] == 1


class TestContractAttribution:
    """Each entrypoint is attributed to its *own* contract. (#2472)"""

    def test_two_contracts_in_one_file_are_attributed_separately(self, tmp_path):
        # `_contract_at` walks the contract declarations and stops at the first
        # one past the function's offset; with only single-contract fixtures
        # that stop was never taken, so a file holding two contracts could have
        # attributed every entrypoint to the last one and no test would notice.
        r = run_surface_sweep(_write(tmp_path, _TWO_CONTRACTS))
        by_fn = {e["function"]: e["contract"] for e in r["entrypoints"]}
        assert by_fn == {"pull": "First", "push": "Second"}


class TestPerLineDedup:
    """The dedup key is (kind, line), not line alone. (#2472)"""

    def test_same_kind_twice_on_a_line_collapses(self, tmp_path):
        # Two `balance[x] -= n` writes and two `.transfer(n)` calls share one
        # source line. Reporting each match separately would give the reviewer
        # four rows pointing at the same line — duplicate work that reads like
        # four distinct consequences.
        r = run_surface_sweep(_write(tmp_path, _ONE_LINE))
        pt = next(e for e in r["entrypoints"] if e["function"] == "payTwo")
        assert len(pt["consequences"]) == 2, pt["consequences"]
        assert {c["line"] for c in pt["consequences"]} == {9}

    def test_different_kinds_on_a_line_both_survive(self, tmp_path):
        # The other half of the key: collapsing on the line alone would drop
        # the value transfer that sits next to the state write, which is
        # exactly the under-enumeration the sweep exists to close (#1968).
        r = run_surface_sweep(_write(tmp_path, _ONE_LINE))
        pt = next(e for e in r["entrypoints"] if e["function"] == "payTwo")
        assert {c["kind"] for c in pt["consequences"]} == {
            "state-write", "value-transfer"}
        assert pt["multiConsequence"] is True

    def test_two_modifiers_on_one_signature_line_report_once(self, tmp_path):
        # `external onlyOwner onlyRole(ADMIN)` matches the modifier pattern
        # twice at the same file line; the guard is one gate, not two.
        r = run_surface_sweep(_write(tmp_path, _ONE_LINE))
        sa = next(e for e in r["entrypoints"] if e["function"] == "sweepAll")
        guards = [c for c in sa["consequences"] if c["kind"] == "access-check"]
        assert len(guards) == 1, guards
        assert guards[0]["line"] == sa["line"]


class TestKeywordlessFallbackVisibility:
    """A `fallback()` with no `external` token is still external. (#2472)"""

    def test_fallback_without_the_external_keyword(self, tmp_path):
        # Pre-0.6 sources spell the fallback without a visibility keyword.
        # Falling through to `continue` there would drop a proxy's entire
        # dispatch surface from the sweep on exactly the legacy code most
        # likely to carry the bug.
        r = run_surface_sweep(_write(tmp_path, _KEYWORDLESS_FALLBACK))
        fb = next(e for e in r["entrypoints"] if e["function"] == "fallback")
        assert fb["visibility"] == "external"
        assert fb["attackerControlled"] is True


class TestMalformedSourceDegrades:
    """A non-str source degrades, it never raises. (#2472)"""

    def test_non_str_source_is_skipped_and_the_rest_still_sweeps(
        self, tmp_path, monkeypatch,
    ):
        # Graceful degradation: `gather_sources` handing back a non-str payload
        # (an unreadable file, a decode failure upstream) must cost that one
        # file, not the whole sweep — an aborted sweep gives the reviewer
        # nothing, and a raised exception in p4 takes the phase with it.
        from audit_core.phases.p4_manual_review import surface_sweep as ss

        monkeypatch.setattr(
            ss, "gather_sources",
            lambda repo: [("src/Bad.sol", None), ("src/Vault.sol", _VAULT)],
        )
        r = ss.run_surface_sweep(tmp_path)
        assert {e["function"] for e in r["entrypoints"]} == {
            "deposit", "setOwner"}


class TestRenderRanksTheMiddleTier:
    """A privileged multi-consequence entrypoint outranks a single-sink one."""

    def test_multi_consequence_outranks_attacker_controlled_single(self, tmp_path):
        # `_rank`'s middle tier — multiConsequence but not attackerControlled —
        # had no fixture, so a renderer that collapsed it into the bottom tier
        # would have buried the admin-only entrypoints that still reach two
        # different sinks below the single-sink permissionless ones. (#2472,
        # #2484)
        r = run_surface_sweep(_write(tmp_path, _ONE_LINE))
        r["entrypoints"].sort(key=lambda e: e["function"])  # scramble the rank
        md = render_markdown(r)
        assert md.index("`Pay.payTwo`") < md.index("`Pay.sweepAll`")
        assert md.index("`Pay.sweepAll`") < md.index("`Pay.bump`")


class TestCliAndValidate:
    """The command and the artifact schema, neither of which had a test."""

    def test_cli_surface_sweep(self, tmp_path, monkeypatch):
        # Nothing exercised `audit-core surface-sweep` end to end: the
        # subcommand could have stopped writing its artifact — or written it to
        # the wrong directory — with the suite still green. (#2472)
        from audit_core.cli import main

        repo = _write(tmp_path / "repo")
        out = tmp_path / "out"
        monkeypatch.setattr(
            sys, "argv",
            ["audit-core", "surface-sweep", str(repo),
             "--output-dir", str(out)],
        )
        main()
        artefact = out / "p4_manual_review" / "surface-sweep.json"
        assert artefact.is_file()
        data = json.loads(artefact.read_text())
        assert data["status"] == "run"
        assert {e["function"] for e in data["entrypoints"]} == {
            "deposit", "setOwner"}

    def test_cli_honours_the_scope_json_it_loads(self, tmp_path, monkeypatch):
        # The CLI reads p0_scoping/scope.json when `--scope` is absent; without
        # a test the wiring could silently pass `None` and sweep out-of-scope
        # files, which is the defect #2483 fixed inside the module. (#2472)
        from audit_core.cli import main

        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "src" / "InScope.sol").write_text(_SCOPED_A)
        (repo / "src" / "Vendored.sol").write_text(_SCOPED_B)
        out = tmp_path / "out"
        p0 = out / "p0_scoping"
        p0.mkdir(parents=True)
        (p0 / "scope.json").write_text(
            json.dumps({"outOfScope": ["Vendored.sol"]}))
        monkeypatch.setattr(
            sys, "argv",
            ["audit-core", "surface-sweep", str(repo),
             "--output-dir", str(out)],
        )
        main()
        data = json.loads(
            (out / "p4_manual_review" / "surface-sweep.json").read_text())
        assert [e["function"] for e in data["entrypoints"]] == ["setFee"]

    def test_artefact_passes_validate(self, tmp_path):
        # surface-sweep.json is a registered artifact but nothing checked the
        # shape the sweep actually writes against the validator, so a field
        # rename would have surfaced only on a real engagement. (#2472)
        from audit_core.validate import validate_audit_output

        out = tmp_path / "out"
        p4 = out / "p4_manual_review"
        p4.mkdir(parents=True)
        res = run_surface_sweep(_write(tmp_path / "repo"))
        (p4 / "surface-sweep.json").write_text(json.dumps(res, indent=2))
        report = validate_audit_output(out)
        bad = [
            i for i in report["issues"]
            if i["artefact"].endswith("surface-sweep.json")
            and i["severity"] == "error"
        ]
        assert bad == []


# ── the sweep follows internal dispatch, and enumerates mutation (#3519) ───

_ORDERBOOK = """\
pragma solidity 0.8.4;
contract Swivel {
    mapping(uint256 => uint16) public fenominator;
    mapping(bytes32 => bool) public cancelled;
    address public admin;

    modifier authorized(address a) { require(msg.sender == a); _; }

    function initiate(Order[] calldata o, uint256[] calldata a) external returns (bool) {
        for (uint256 i; i < o.length; i++) {
            initiateZcTokenFillingZcTokenInitiate(o[i], a[i]);
        }
        return true;
    }

    function initiateZcTokenFillingZcTokenInitiate(Order calldata o, uint256 a) internal {
        Erc20(o.underlying).transferFrom(msg.sender, o.maker, a);
    }

    function setFee(uint256 i, uint16 d) external authorized(admin) {
        fenominator[i] = d;
    }

    function validOrderHash(bytes32 h) external view returns (bool) {
        return !cancelled[h];
    }
}
"""


def _sweep(tmp_path, source=_ORDERBOOK):
    from audit_core.phases.p4_manual_review.surface_sweep import run_surface_sweep

    (tmp_path / "src").mkdir(exist_ok=True)
    (tmp_path / "src" / "Swivel.sol").write_text(source)
    return run_surface_sweep(tmp_path, scope={})


class TestInternalDispatchIsFollowed:
    """`initiate` and `exit` are the orderbook -- 100% of that protocol's value
    flow runs through them -- and both contain only a loop and internal calls.
    The external sinks live one level down in the eight filling helpers. A sink
    extractor that looks only at the body found none and dropped both."""

    def test_the_dispatching_entrypoint_is_enumerated(self, tmp_path):
        names = [e["function"] for e in _sweep(tmp_path)["entrypoints"]]
        assert "initiate" in names

    def test_the_callee_sink_is_attributed_to_it(self, tmp_path):
        entry = next(e for e in _sweep(tmp_path)["entrypoints"]
                     if e["function"] == "initiate")
        kinds = {c["kind"] for c in e_cons(entry)}
        assert "value-transfer" in kinds or "external-call" in kinds

    def test_the_hop_is_named_in_the_note(self, tmp_path):
        entry = next(e for e in _sweep(tmp_path)["entrypoints"]
                     if e["function"] == "initiate")
        notes = " ".join(c["note"] for c in e_cons(entry))
        assert "reached via" in notes
        assert "initiateZcTokenFillingZcTokenInitiate" in notes


def e_cons(entry):
    return entry["consequences"]


class TestMutationIsSurfaceWithoutASink:
    """`setFee` writes an unbounded fee denominator and makes no external call,
    so a sink-driven enumeration never saw it -- nor any other privileged setter
    in the protocol."""

    def test_a_state_writing_setter_is_enumerated(self, tmp_path):
        entries = {e["function"]: e for e in _sweep(tmp_path)["entrypoints"]}
        assert "setFee" in entries
        assert entries["setFee"]["privileged"] is True

    def test_a_view_function_is_not_surface(self, tmp_path):
        names = [e["function"] for e in _sweep(tmp_path)["entrypoints"]]
        assert "validOrderHash" not in names

    def test_a_parameterless_view_is_not_surface(self, tmp_path):
        src = ("contract C { function peek() external view returns (uint256) "
               "{ return x; } }")
        assert _sweep(tmp_path, src)["entrypoints"] == []


class TestTheDropIsVisible:
    """A run that omitted a protocol's two primary entrypoints looked like a
    complete sweep of 26."""

    def test_considered_and_emitted_are_both_reported(self, tmp_path):
        notes = _sweep(tmp_path)["notes"]
        assert "of 3 external/public function(s) enumerated" in notes

    def test_an_empty_sweep_still_reports_what_it_considered(self, tmp_path):
        src = "contract C { function peek() external view returns (uint256) { return 1; } }"
        assert "out of 1 considered" in _sweep(tmp_path, src)["notes"]


# ── Jev 4.13 / 4.14: labels and rank from the entrypoint body (#3907, #3908) ─

_GATED = """pragma solidity ^0.8.0;
contract Gate {
    uint256 public lastCheckpoint;
    address public keeper;
    modifier whenKeeper() { require(msg.sender == keeper); _; }
    // a project-local guard name the modifier regex does not know (#2460 shape)
    function checkpoint(uint256 at) external whenKeeper {
        lastCheckpoint = at;
    }
    function poke(uint256 v) external {
        lastCheckpoint = v;
        payable(msg.sender).transfer(v);
    }
}
"""


def _jev_repo(tmp_path, src=_GATED):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Gate.sol").write_text(src)
    out = tmp_path / "out" / "p4_manual_review"
    return repo, out


def _stub(state_map):
    from audit_core import jev

    def fn(name, q, state):
        eps = {e["id"]: e for e in state["entrypoints"]}
        key, _, rest = name.partition(".")
        fname = eps[key]["function"]
        return state_map(fname, rest, q)

    return jev.StubTransport(fn)


class TestJevSweep:
    def test_no_key_is_byte_identical(self, tmp_path):
        repo, out = _jev_repo(tmp_path)
        base = run_surface_sweep(repo)
        wired = run_surface_sweep(repo, output_dir=out)
        assert json.dumps(wired) == json.dumps(base)
        assert "jev" not in json.dumps(wired)
        assert not (out.parent / "jev-decisions.json").exists()

    def test_labels_land_with_the_regex_value_beside_them(self, tmp_path):
        from audit_core import jev

        repo, out = _jev_repo(tmp_path)
        base = {e["function"]: e for e in run_surface_sweep(repo)["entrypoints"]}
        # The regex does not know `whenKeeper`, so it reads checkpoint as
        # attacker-controlled; and `lastCheckpoint` is a neutral name, so the
        # write is not a consequence at all.
        assert base["checkpoint"]["privileged"] is False
        assert base["checkpoint"]["attackerControlled"] is True

        def answers(fname, rest, q):
            if rest == "privileged":
                return 0.95 if fname == "checkpoint" else 0.05
            if rest == "attackerControlled":
                return 0.05 if fname == "checkpoint" else 0.95
            if rest == "rank":
                return 3 if fname == "poke" else 0
            if rest.endswith(".critical"):
                return 0.9
            return None  # sink kind: the stub's first label, "delegatecall"

        stub = _stub(answers)
        with jev.override_transport(stub):
            r = run_surface_sweep(repo, output_dir=out)
        eps = {e["function"]: e for e in r["entrypoints"]}
        cp = eps["checkpoint"]
        assert cp["privileged"] is True
        assert cp["jev"]["privileged"]["heuristicValue"] is False
        assert cp["attackerControlled"] is False
        assert cp["jev"]["attackerControlled"]["heuristicValue"] is True
        # A critical write to a neutrally named variable is labelled critical.
        writes = [c for c in eps["poke"]["consequences"] if c["kind"] == "state-write"]
        assert writes and "lastCheckpoint" in writes[0]["note"]
        assert writes[0]["jev"]["kind"]["heuristicValue"] is None
        # One request for the file, carrying the body.
        assert len(stub.calls) == 1
        assert "lastCheckpoint = v" in json.dumps(stub.calls[0]["state"])
        ids = {d["id"] for d in jev.load_decisions(out.parent)}
        assert cp["jev"]["privileged"]["jevDecisionId"] in ids
        # 4.14: the Score orders the sweep and keeps the bucket beside it.
        assert r["entrypoints"][0]["function"] == "poke"
        assert eps["poke"]["rank"] == 3
        assert eps["poke"]["jev"]["rank"]["heuristicValue"] in (0, 1, 2, 3)
        on_disk = json.loads((out / "surface-sweep.json").read_text())
        assert on_disk["entrypoints"][0]["function"] == "poke"

    def test_undecided_noul_keeps_the_regex_label(self, tmp_path):
        from audit_core import jev

        repo, out = _jev_repo(tmp_path)
        with jev.override_transport(_stub(lambda f, rest, q: 0.5 if "." not in rest else None)):
            r = run_surface_sweep(repo, output_dir=out)
        cp = next(e for e in r["entrypoints"] if e["function"] == "checkpoint")
        assert cp["privileged"] is False
        assert cp["jev"]["privileged"]["applied"] is False

    def test_sink_kind_choice_relabels_above_threshold(self, tmp_path):
        from audit_core import jev

        repo, out = _jev_repo(tmp_path)

        def answers(fname, rest, q):
            if rest.endswith(".kind"):
                return {"type": "choice", "choice": "value-transfer", "confidence": 0.95}
            return 0.5

        with jev.override_transport(_stub(answers)):
            r = run_surface_sweep(repo, output_dir=out)
        poke = next(e for e in r["entrypoints"] if e["function"] == "poke")
        assert {c["kind"] for c in poke["consequences"]} == {"value-transfer"}
        assert poke["consequences"][0]["jev"]["kind"]["heuristicValue"]

    def test_render_orders_by_rank_then_bucket(self):
        from audit_core.phases.p4_manual_review.surface_sweep import _order_key

        a = {"function": "a", "attackerControlled": True, "multiConsequence": True}
        b = {"function": "b", "attackerControlled": False, "multiConsequence": False}
        assert sorted([b, a], key=_order_key)[0] is a  # no score: bucket order
        b["rank"] = 3
        a["rank"] = 0
        assert sorted([a, b], key=_order_key)[0] is b
        md = render_markdown({"entrypoints": [a, b]})
        assert md.index("`.b`") < md.index("`.a`")
