"""Phase 0's typed-model (Jev) consumers, rows 0.1 to 0.15. (#3712)

Every row is tested three ways: the no-key path writes what it always wrote
(no ``jev`` map, no ``jev-decisions.json``), a stubbed answer fills the field
with its decision id and keeps the heuristic beside it, and the row's offline
acceptance bullets. The bench bullets (golden-corpus agreement, thresholds)
need a keyed run and are not faked here.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core import jev
from audit_core.jev import StubTransport


def _w(root: Path, rel: str, text: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def _no_jev(obj) -> None:
    assert '"jev"' not in json.dumps(obj), "a run without the key grew a jev map"


def _ids_resolve(root: Path) -> None:
    errors = [i for i in jev.validation_issues(root) if i[0] == "error"]
    assert errors == [], errors


def _state_text(state) -> str:
    return json.dumps(state, sort_keys=True)


# ── 0.1 / 0.2: scope_recon upgrade families and in-scope selection ──────────


def _recon_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    _w(repo, "foundry.toml", "[profile.default]\n")
    # The regex reads the comment and calls this UUPS.
    _w(repo, "src/Vault.sol",
       "// not UUPSUpgradeable, see docs\ncontract Vault { uint x; function f() external { x = 1; } }\n")
    # A hand-rolled EIP-1167 factory the regex vocabulary does not name.
    _w(repo, "src/Factory.sol",
       "contract Factory { function make() external returns (address a) { "
       "assembly { a := create(0, 0, 0x37) } } }\n")
    # Audited code that happens to live under test/.
    _w(repo, "test/Core.sol", "contract Core { function g() external {} }\n")
    _w(repo, "test/Core.t.sol", "contract CoreTest { function testG() public {} }\n")
    return repo


def _recon_answers(name, q, state):
    text = _state_text(state)
    if name == "inScope":
        if "test/Core.sol" in text:
            return 0.95
        if "Core.t.sol" in text:
            return 0.05
        return 0.9
    if name == "UUPS":
        return 0.05
    if name == "MinimalProxy":
        return 0.92 if "Factory" in text else 0.05
    if q.get("type") == "noul":
        return 0.05
    return None


def test_recon_no_key_writes_no_jev(tmp_path):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    repo = _recon_repo(tmp_path)
    out = tmp_path / "out" / "p0_scoping"
    scope = run_scope_recon(repo, output_dir=out, skip_tools=True)
    d = scope.to_dict()
    _no_jev(d)
    assert d["upgradeModel"] == "UUPS" and d["upgradeSurface"] == "detected"
    assert "test/Core.sol" not in d["inScope"]
    assert not (tmp_path / "out" / jev.DECISIONS_FILE).exists()


def test_recon_in_scope_and_upgrade_answers(tmp_path):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    repo = _recon_repo(tmp_path)
    out = tmp_path / "out" / "p0_scoping"
    with jev.override_transport(StubTransport(_recon_answers)):
        scope = run_scope_recon(repo, output_dir=out, skip_tools=True)
    d = scope.to_dict()
    # 0.2: audited source under test/ is in scope; the test file is not.
    assert "test/Core.sol" in d["inScope"]
    assert "test/Core.t.sol" not in d["inScope"]
    files = d["jev"]["inScope"]["files"]
    assert files["test/Core.sol"]["heuristicValue"] == "out"
    assert files["test/Core.sol"]["value"] == "in"
    assert jev.is_decision_id(files["test/Core.sol"]["jevDecisionId"])
    assert "test/Core.sol" not in d["outOfScope"]
    # 0.1: the comment no longer reads as UUPS, the clone factory is found.
    assert d["upgradeModel"] == "MinimalProxy"
    assert d["upgradeSurface"] == "detected"
    ann = d["jev"]["upgradeModel"]
    assert ann["heuristicValue"] == "UUPS"
    assert ann["families"]["MinimalProxy"]["value"] == "yes"
    assert d["jev"]["upgradeSurface"]["heuristicValue"] == "detected"
    _ids_resolve(tmp_path / "out")


def test_recon_answer_is_stable_across_runs(tmp_path):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    repo = _recon_repo(tmp_path)
    outs = []
    with jev.override_transport(StubTransport(_recon_answers)):
        for i in range(2):
            out = tmp_path / f"out{i}" / "p0_scoping"
            outs.append(json.dumps(run_scope_recon(repo, output_dir=out,
                                                   skip_tools=True).to_dict(),
                                   sort_keys=True))
    assert outs[0] == outs[1]


def test_upgrade_three_states():
    from audit_core.phases.p0_scoping.scope_recon import (
        UPGRADE_SURFACE_NONE_FOUND,
        UPGRADE_SURFACE_UNKNOWN,
        apply_upgrade_answers,
    )

    def ans(p):
        return jev.JevAnswer("x", "noul", p, p, {}, None, "m", "d", "JEV-000000000001")

    fams = ("UUPS", "TransparentProxy", "Beacon", "Diamond", "MinimalProxy", "MetaProxy",
            "ERC1967Storage", "NamespacedStorage", "MutableImplementation")
    low = {"A.sol": {f: ans(0.05) for f in fams}}
    model, surface, _ = apply_upgrade_answers(("", "none-found"), False, low, ["A.sol"])
    assert (model, surface) == ("", UPGRADE_SURFACE_NONE_FOUND)
    # Uncertain everywhere: unknown, never the more probable "none-found".
    mid = {"A.sol": {f: ans(0.4) for f in fams}}
    model, surface, _ = apply_upgrade_answers(("", "none-found"), False, mid, ["A.sol"])
    assert (model, surface) == ("", UPGRADE_SURFACE_UNKNOWN)
    # An unanswered file cannot support none-found.
    model, surface, _ = apply_upgrade_answers(("", "none-found"), False, low,
                                              ["A.sol", "B.sol"])
    assert surface == UPGRADE_SURFACE_UNKNOWN
    # The uncertain band keeps a family the regex found.
    mid_uups = {"A.sol": {**{f: ans(0.05) for f in fams}, "UUPS": ans(0.4)}}
    model, surface, _ = apply_upgrade_answers(("UUPS, InitializerBased", "detected"), True,
                                              mid_uups, ["A.sol"])
    assert (model, surface) == ("UUPS, InitializerBased", "detected")


def test_in_scope_pins_and_never_empties():
    from audit_core.phases.p0_scoping.scope_recon import apply_in_scope_answers

    def ans(p):
        return jev.JevAnswer("inScope", "noul", p, p, {}, None, "m", "d", "JEV-000000000002")

    in_files = ["src/A.sol", "src/B.sol"]
    new_in, _, ann, _ = apply_in_scope_answers(
        in_files, [], {"src/A.sol": ans(0.05), "src/B.sol": ans(0.05)})
    assert new_in == in_files and "notApplied" in ann
    new_in, new_out, ann, undecided = apply_in_scope_answers(
        in_files, ["test/C.sol"],
        {"src/A.sol": ans(0.05), "src/B.sol": ans(0.5), "test/C.sol": ans(0.9)},
        pinned={"test/C.sol"})
    assert new_in == ["src/B.sol"]
    assert undecided == ["src/B.sol"]
    assert "test/C.sol" in new_out and ann["files"]["test/C.sol"]["pinned"]
