"""Phase 1 Jev consumer, row 1.13: fork-delta hunk class and hunk risk. (#3867)"""

from __future__ import annotations

from audit_core.phases.p1_fingerprinting.fork_delta import base_source, run_fork_delta
from tests.test_jev_p1 import _decision_ids, _stub, _walk_ids

BASE = base_source("uniswap-v2-core", "1.0.0", "UniswapV2ERC20")
FORK = BASE.replace(
    "    function _mint(address to, uint value) internal {",
    "    function sweep(address to) external {\n"
    "        payable(to).transfer(address(this).balance);\n"
    "    }\n\n"
    "    function _mint(address to, uint value) internal {",
).replace("string public constant name = 'Uniswap V2';", "string public constant name = 'Fork V2';")


def _ids(art):
    return [(f["forkBase"], f["version"], f["baseContract"], f["confidence"])
            for f in art["forks"]]


def test_no_key_and_no_output_dir_are_unchanged(tmp_path):
    a = run_fork_delta([("src/Token.sol", FORK)])
    b = run_fork_delta([("src/Token.sol", FORK)],
                       output_dir=tmp_path / "audit-output" / "p1_fingerprinting")
    assert a == b
    assert all("jev" not in h for h in a["forks"][0]["changedHunks"])


def test_score_orders_review_queue_and_class_is_filled(tmp_path):
    root = tmp_path / "audit-output"
    keyless = run_fork_delta([("src/Token.sol", FORK)])

    def ans(name, q, state):
        hunks = {h["id"]: h for h in state["hunks"]}
        hid = name.split(".")[0]
        change = hunks[hid]["change"]
        if name.endswith(".risk"):
            return 1 if "transfer" in change else 4  # deliberately invert the weights
        return "modified-logic"

    with _stub(ans):
        art = run_fork_delta([("src/Token.sol", FORK)],
                             output_dir=root / "p1_fingerprinting")
    assert _ids(art) == _ids(keyless)  # the base match is measured, not judged
    hunks = art["forks"][0]["changedHunks"]
    for h in hunks:
        assert h["jev"]["risk"]["jevDecisionId"]
        assert "heuristicValue" in h["jev"]["risk"]
    replaced = [h for h in hunks if "kind" in h.get("jev", {})]
    assert replaced and all(h["kind"] == "modified-logic" for h in replaced)
    assert all(h["jev"]["kind"]["heuristicValue"] for h in replaced)
    top = art["reviewOrder"][0]
    top_hunk = next(h for h in hunks
                    if f"{h['file']}:{h['startLine']}-{h['endLine']}" == top)
    assert "transfer" not in top_hunk["snippet"]
    assert sorted(art["reviewOrder"]) == sorted(keyless["reviewOrder"])
    assert set(_walk_ids(art)) <= _decision_ids(root)


def test_low_confidence_class_keeps_heuristic(tmp_path):
    def ans(name, q, state):
        if name.endswith(".kind"):
            return {"type": "choice", "choice": "rename", "confidence": 0.3,
                    "probabilities": {"rename": 0.3}}
        return 2

    keyless = run_fork_delta([("src/Token.sol", FORK)])
    with _stub(ans):
        art = run_fork_delta([("src/Token.sol", FORK)],
                             output_dir=tmp_path / "o" / "p1_fingerprinting")
    for k, h in zip(keyless["forks"][0]["changedHunks"], art["forks"][0]["changedHunks"],
                    strict=True):
        assert h["kind"] == k["kind"]
        if "kind" in h.get("jev", {}):
            assert h["jev"]["kind"]["value"] == "unknown"
