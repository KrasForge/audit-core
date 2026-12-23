"""Phase 2 consumers of the typed-decision model (#3714, rows 2.1 to 2.15).

Every test stubs the transport. Two shapes recur:

* **keyless**: ``TYPESAFE_API_KEY`` unset and a transport that fails the test
  if it is called; the producer's output must equal what it was before the
  model existed (the existing per-module tests pin those bytes; here we check
  that nothing is asked and nothing new is written);
* **keyed**: a fake that answers each question by name from a table, so a test
  states exactly which answer it is checking the effect of.

No test validates a stage by an expected finding appearing.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from audit_core import jev, jev_state
from audit_core.phases.p2_threat_modeling import jev_p2

# ── the fake model ─────────────────────────────────────────────────────────


def noul(p: float) -> dict:
    return {"type": "noul", "noul": p}


def choice(label: str, conf: float = 0.9) -> dict:
    return {"type": "choice", "choice": label, "confidence": conf,
            "probabilities": {label: conf}}


def score(level: int, n: int, conf: float = 0.9) -> dict:
    probs = {str(i): ((1 - conf) / max(1, n - 1)) for i in range(n)}
    probs[str(level)] = conf
    return {"type": "score", "score": float(level), "confidence": conf,
            "probabilities": probs}


def _default(q: dict) -> dict:
    if q["type"] == "noul":
        return noul(0.5)
    if q["type"] == "choice":
        return choice(next(iter(q["criteria"])), 0.1)
    return score(0, len(q["criteria"]), 0.1)


Answerer = Callable[[object, str, dict], dict | None]


class Fake:
    """Answers each question with ``answerer(state, name, wire)``.

    ``None`` from the answerer means "no opinion": a low-confidence default
    that every consumer must treat as unknown.
    """

    def __init__(self, answerer: Answerer | None = None) -> None:
        self.answerer = answerer or (lambda s, n, q: None)
        self.calls: list[tuple] = []

    def __call__(self, state, questions, model):
        self.calls.append((state, questions))
        out = {}
        for name, q in questions.items():
            a = self.answerer(state, name, q)
            out[name] = a if a is not None else _default(q)
        return {"model": "jev-test-p2", "answers": out}


@pytest.fixture(autouse=True)
def _clean():
    jev_state.reset_memo()
    jev_p2.reset()
    yield
    jev.set_transport(None)
    jev_state.reset_memo()
    jev_p2.reset()


@pytest.fixture
def keyless(monkeypatch):
    monkeypatch.delenv(jev.API_KEY_ENV, raising=False)

    def boom(*a, **k):
        raise AssertionError("the model must not be asked without a key")

    jev.set_transport(boom)


@pytest.fixture
def keyed(monkeypatch):
    monkeypatch.setenv(jev.API_KEY_ENV, "test-key")

    def install(answerer: Answerer | None = None) -> Fake:
        fake = Fake(answerer)
        jev.set_transport(fake)
        return fake

    return install


def _jev_ids(obj) -> list[str]:
    return [d for _p, d in jev.decision_ids_in(obj)]


def _recorded(out_dir: Path) -> set[str]:
    return {r["id"] for r in jev.load_decisions(out_dir)["decisions"]}


def _no_jev_anywhere(obj) -> bool:
    return "jev" not in json.dumps(obj)


VAULT_SOL = """\
pragma solidity ^0.8.20;
contract Vault {
    address public owner;
    mapping(address => uint256) public nonces;
    modifier onlyOwner() { require(msg.sender == owner); _; }
    function deposit(uint256 amount) external { shares[msg.sender] += amount; }
    function withdraw(uint256 s) external { shares[msg.sender] -= s; }
    function setFee(uint256 f) external onlyOwner { fee = f; }
    function rescue(address t) external onlyOwner { t.call(""); }
    function permit(address o, uint8 v, bytes32 r, bytes32 s) external {
        address signer = ecrecover(keccak256(abi.encode(o)), v, r, s);
        require(signer == o);
    }
    function previewDeposit(uint256 a) external view returns (uint256) { return a; }
}
"""


@pytest.fixture
def repo(tmp_path) -> Path:
    r = tmp_path / "repo"
    (r / "src").mkdir(parents=True)
    (r / "src" / "Vault.sol").write_text(VAULT_SOL)
    return r


@pytest.fixture
def out(tmp_path) -> Path:
    o = tmp_path / "audit-output" / "p2_threat_modeling"
    o.mkdir(parents=True)
    return o


# ── shared helper ──────────────────────────────────────────────────────────


def test_question_vocabularies_match_their_producers():
    from audit_core import jev_questions
    from audit_core.phases.p0_scoping.target_profile import _OBJECTIVE_MAP
    from audit_core.phases.p1_fingerprinting.surface_scan import BUCKET_SIGNALS

    assert set(jev_questions.PROTOCOL_TYPES) == set(_OBJECTIVE_MAP)
    assert set(jev_questions.PROTOCOL_CATEGORIES) == set(BUCKET_SIGNALS)
    assert set(jev_questions.PROTOCOL_CATEGORY) == set(BUCKET_SIGNALS)


def test_candidate_functions_rank_header_hits_first(repo):
    refs = jev_p2.candidate_functions(repo, ["owner"])
    assert refs and refs[0].name in {"setFee", "rescue"}
    assert all(r.file == "src/Vault.sol" for r in refs)


def test_code_state_carries_bodies_and_one_skeleton(repo):
    refs = jev_p2.candidate_functions(repo, ["owner"])
    state = jev_p2.code_state(repo, refs, context={"k": 1})
    assert state["k"] == 1
    assert {f["name"] for f in state["functions"]} == {r.name for r in refs}
    assert list(state["contracts"]) == ["Vault"]


# ── 2.1 boundary template and risk per actor (#3741) ───────────────────────


def _actors(*names, **extra):
    return {"actors": [{"name": n, **extra} for n in names], "authModel": ""}


def test_2_1_keyless_unchanged(keyless, repo, out):
    from audit_core.phases.p2_threat_modeling.trust_boundaries import run_trust_boundaries

    actors = _actors("ProxyAdmin", "none detected")
    tm = run_trust_boundaries(repo, actors, {}, {}, {}, output_dir=out).to_dict()
    assert _no_jev_anywhere(tm)
    assert [b["name"] for b in tm["trustBoundaries"]] == ["Proxy to implementation"]
    assert not (out.parent / jev.DECISIONS_FILE).exists()


def test_2_1_keyed_template_and_risk_carry_ids_and_heuristic(keyed, repo, out):
    from audit_core.phases.p2_threat_modeling.trust_boundaries import run_trust_boundaries

    def answer(state, name, q):
        who = state["actor"]["name"]
        if name == "realActor":
            return noul(0.95 if who == "owner" else 0.05)
        if name == "template" and who == "owner":
            return choice("pauser")
        if name == "riskLevel" and who == "owner":
            return score(3, 4)
        return None

    keyed(answer)
    actors = _actors("owner", "none detected")
    tm = run_trust_boundaries(repo, actors, {}, {}, {}, output_dir=out).to_dict()
    names = [b["name"] for b in tm["trustBoundaries"]]
    # The model relabelled owner; "none detected" was answered not real, so the
    # model added nothing for it (#3511).
    assert names == ["Emergency role to protocol state"]
    b = tm["trustBoundaries"][0]
    assert b["riskLevel"] == "critical"
    rec = b["jev"]["actors"]["owner"]
    assert rec["template"]["heuristicValue"] == "owner"
    assert rec["riskLevel"]["heuristicValue"] == "medium"
    assert set(_jev_ids(tm)) <= _recorded(out)


def test_2_1_low_confidence_keeps_the_substring_answer(keyed, repo, out):
    from audit_core.phases.p2_threat_modeling.trust_boundaries import run_trust_boundaries

    keyed()  # every answer low-confidence
    tm = run_trust_boundaries(repo, _actors("ProxyAdmin"), {}, {}, {}, output_dir=out).to_dict()
    b = tm["trustBoundaries"][0]
    assert b["name"] == "Proxy to implementation"
    assert b["riskLevel"] == "medium"
    assert b["jev"]["actors"]["ProxyAdmin"]["template"]["heuristicValue"] == "proxy_admin"


def test_2_1_validate_passes_on_mixed_boundaries(keyed, repo, out, monkeypatch):
    from audit_core.phases.p2_threat_modeling.trust_boundaries import run_trust_boundaries
    from audit_core.validate import _check_jev_decisions

    keyed(lambda s, n, q: choice("oracle") if n == "template" else None)
    actors = {"actors": [{"name": "owner"}], "trustBoundaries": ["Manual boundary"]}
    tm = run_trust_boundaries(repo, actors, {}, {}, {}, output_dir=out).to_dict()
    (out / "threat-model.json").write_text(json.dumps(tm))
    errors = [i for i in _check_jev_decisions(out.parent) if i.severity == "error"]
    assert errors == []


# ── 2.2 dependency is a runtime boundary (#3742) ───────────────────────────


def _deps_surface():
    return {"dependencies": [
        {"name": "@openzeppelin/contracts", "type": "npm", "files": ["src/Vault.sol"]},
        {"name": "eslint", "type": "npm", "files": [], "bugFamilies": []},
        {"name": "prettier", "type": "npm", "files": [], "bugFamilies": []},
    ]}


@pytest.fixture
def oz_repo(repo):
    src = repo / "src" / "Vault.sol"
    src.write_text('import "@openzeppelin/contracts/token/ERC20/IERC20.sol";\n' + VAULT_SOL)
    return repo


def test_2_2_keyless_unchanged(keyless, oz_repo, out):
    from audit_core.phases.p2_threat_modeling.trust_boundaries import run_trust_boundaries

    tm = run_trust_boundaries(oz_repo, {}, {}, _deps_surface(), {}, output_dir=out).to_dict()
    assert [b["name"] for b in tm["trustBoundaries"]] == ["Protocol to @openzeppelin/contracts"]
    assert _no_jev_anywhere(tm)


def test_2_2_model_yes_cannot_exceed_what_the_code_imports(keyed, oz_repo, out):
    from audit_core.phases.p2_threat_modeling.trust_boundaries import run_trust_boundaries

    keyed(lambda s, n, q: noul(0.99))
    tm = run_trust_boundaries(oz_repo, {}, {}, _deps_surface(), {}, output_dir=out).to_dict()
    dep_bounds = [b for b in tm["trustBoundaries"] if b["name"].startswith("Protocol to ")]
    assert len(dep_bounds) <= 1  # only one dependency is imported by in-scope code
    filtered = tm["jev"]["filteredDependencies"]
    assert {f["name"] for f in filtered} == {"eslint", "prettier"}
    assert all(f["decisionId"] for f in filtered)
    assert set(_jev_ids(tm)) <= _recorded(out)


def test_2_2_model_no_filters_and_records(keyed, oz_repo, out):
    from audit_core.phases.p2_threat_modeling.trust_boundaries import run_trust_boundaries

    keyed(lambda s, n, q: noul(0.05))
    tm = run_trust_boundaries(oz_repo, {}, {}, _deps_surface(), {"jev": {"other": 1}},
                              output_dir=out).to_dict()
    assert not [b for b in tm["trustBoundaries"] if b["name"].startswith("Protocol to ")]
    rows = {f["name"]: f for f in tm["jev"]["filteredDependencies"]}
    assert rows["@openzeppelin/contracts"]["heuristicValue"] is True
    assert rows["@openzeppelin/contracts"]["probability"] == 0.05
    assert tm["jev"]["other"] == 1  # another producer's record is kept


# ── 2.3 boundary to risk cluster with defence polarity (#3743) ─────────────

GUARDED_SOL = """\
pragma solidity ^0.8.20;
contract Hook {
    modifier nonReentrant() { _; }
    function onTokenCallback(address from, uint256 amount) external nonReentrant {
        balances[from] += amount;
    }
}
"""


def _callback_boundary():
    return {"name": "Protocol to ERC-777 token callback",
            "crossingData": "token callback crosses trust boundary",
            "validation": "", "assumptions": [], "riskLevel": "high"}


def _run_ba(repo, out):
    from audit_core.phases.p2_threat_modeling.boundary_analysis import run_boundary_analysis

    tm = {"trustBoundaries": [_callback_boundary()]}
    return run_boundary_analysis(repo, tm, {}, {}, {}, {}, output_dir=out).to_dict()


def test_2_3_keyless_unchanged(keyless, repo, out):
    tm = _run_ba(repo, out)
    names = [c["name"] for c in tm["riskClusters"]]
    assert "Protocol to ERC-777 token callback: Reentrancy via token callback" in names
    assert _no_jev_anywhere(tm)


def test_2_3_present_guard_does_not_fire_its_absence(keyed, tmp_path, out):
    r = tmp_path / "g"
    (r / "src").mkdir(parents=True)
    (r / "src" / "Hook.sol").write_text(GUARDED_SOL)

    def answer(state, name, q):
        guarded = any("nonReentrant" in f["function"] for f in state.get("functions", []))
        if "reentrancy-via-token-callback" in name:
            return noul(0.05 if guarded else 0.95)
        return None

    keyed(answer)
    tm = _run_ba(r, out)
    names = [c["name"] for c in tm["riskClusters"]]
    assert not any(n.endswith("Reentrancy via token callback") for n in names)
    # every model-kept cluster carries its id, and the keyword match beside it
    for c in tm["riskClusters"]:
        if c.get("jev"):
            assert c["jev"]["absence"]["decisionId"] in _recorded(out)
            assert "heuristicValue" in c["jev"]["absence"]


def test_2_3_absent_guard_keeps_the_cluster_with_its_id(keyed, repo, out):
    keyed(lambda s, n, q: noul(0.95) if "reentrancy-via-token-callback" in n else None)
    tm = _run_ba(repo, out)
    c = next(c for c in tm["riskClusters"] if c["name"].endswith("Reentrancy via token callback"))
    assert c["jev"]["absence"]["heuristicValue"] is True
    assert set(_jev_ids(tm)) <= _recorded(out)


# ── 2.4 assumption enforced in code, and where (#3744) ─────────────────────

SIG = "Signatures include domain separator, deadline, and nonce to prevent replay"

NONCE_SOL = """\
pragma solidity ^0.8.0;
contract P {
    mapping(address => uint256) public nonces;
    function permit(address o, uint8 v, bytes32 r, bytes32 s) external {
        address signer = ecrecover(keccak256(abi.encode(o, nonces[o]++)), v, r, s);
        require(signer == o);
    }
    function other() external {}
}
"""


def _assumption(text=SIG):
    from audit_core.models import EnvironmentAssumption

    return EnvironmentAssumption(assumption=text, breakageConsequence="replay")


@pytest.fixture
def nonce_repo(tmp_path):
    r = tmp_path / "n"
    (r / "src").mkdir(parents=True)
    (r / "src" / "P.sol").write_text(NONCE_SOL)
    return r


def test_2_4_keyless_unchanged(keyless, nonce_repo, out):
    from audit_core.phases.p2_threat_modeling.environment_audit import (
        _detect_enforcement,
        _jev_enforcement,
    )

    a = _assumption()
    _detect_enforcement([a], nonce_repo, {}, is_soroban=False)
    before = (a.enforcedInCode, a.enforcementLocation)
    _jev_enforcement([a], nonce_repo, {}, out, is_soroban=False)
    assert (a.enforcedInCode, a.enforcementLocation) == before == (True, "src/P.sol:4")
    assert a.jev == {}


def test_2_4_model_no_clears_a_regex_enforced(keyed, nonce_repo, out):
    from audit_core.phases.p2_threat_modeling.environment_audit import (
        _detect_enforcement,
        _jev_enforcement,
    )

    keyed(lambda s, n, q: noul(0.05) if n.startswith("enforces") else None)
    a = _assumption()
    _detect_enforcement([a], nonce_repo, {}, is_soroban=False)
    _jev_enforcement([a], nonce_repo, {}, out, is_soroban=False)
    assert a.enforcedInCode is False and a.enforcementLocation == ""
    rec = a.jev["enforcedInCode"]
    assert rec["state"] == "no" and rec["heuristicValue"] is True
    assert rec["heuristicLocation"] == "src/P.sol:4"
    assert set(_jev_ids(a.jev)) <= _recorded(out)


def test_2_4_model_yes_sets_the_chosen_site(keyed, nonce_repo, out):
    from audit_core.phases.p2_threat_modeling.environment_audit import _jev_enforcement

    def answer(state, name, q):
        if name.startswith("enforces"):
            return noul(0.95)
        if name == "site":
            return choice(next(k for k in q["criteria"] if "permit" in k))
        return None

    keyed(answer)
    a = _assumption()
    _jev_enforcement([a], nonce_repo, {}, out, is_soroban=False)
    assert a.enforcedInCode is True
    assert a.enforcementLocation == "src/P.sol:4"
    assert a.jev["enforcementSite"]["decisionId"] in _recorded(out)


def test_2_4_unsure_is_unknown_not_false(keyed, nonce_repo, out):
    from audit_core.phases.p2_threat_modeling.environment_audit import _jev_enforcement

    keyed()  # every Noul at 0.5
    a = _assumption("Privileged actor 'owner' acts honestly and does not abuse powers: permit")
    _jev_enforcement([a], nonce_repo, {}, out, is_soroban=False)
    assert a.jev["enforcedInCode"]["state"] == "unknown"
    assert a.enforcedInCode is False  # the regex value, untouched


def test_2_4_assumption_with_no_candidate_is_not_asked(keyed, nonce_repo, out):
    from audit_core.phases.p2_threat_modeling.environment_audit import _jev_enforcement

    fake = keyed()
    a = _assumption("Zzzz qqqq xxxx")
    _jev_enforcement([a], nonce_repo, {}, out, is_soroban=False)
    assert fake.calls == [] and a.jev == {}


# ── 2.5 external state read classified from its body (#3746) ──────────────

READ_SOL = """\
pragma solidity ^0.8.0;
interface IOracle { function latestAnswer() external view returns (int256); }
contract R {
    IOracle oracle;
    uint256 lastBlock;
    function price() external returns (uint256) {
        lastBlock = block.number; // unrelated: not stale-checking anything
        return uint256(oracle.latestAnswer());
    }
}
"""


@pytest.fixture
def read_repo(tmp_path):
    r = tmp_path / "rd"
    (r / "src").mkdir(parents=True)
    (r / "src" / "R.sol").write_text(READ_SOL)
    return r


def _reads(read_repo):
    from audit_core.phases.p2_threat_modeling.environment_audit import (
        _scan_external_state_dependencies,
    )

    deps = _scan_external_state_dependencies(read_repo, {})
    assert deps, "fixture must produce a read site"
    return deps


def test_2_5_keyless_unchanged(keyless, read_repo, out):
    from audit_core.phases.p2_threat_modeling.environment_audit import _jev_external_reads

    deps = _reads(read_repo)
    before = [d.__dict__.copy() for d in deps]
    _jev_external_reads(deps, read_repo, out)
    assert [d.__dict__ for d in deps] == before


def test_2_5_unrelated_check_does_not_validate_above_threshold(keyed, read_repo, out):
    from audit_core.phases.p2_threat_modeling.environment_audit import _jev_external_reads

    def answer(state, name, q):
        return {"validated": noul(0.1), "temporalWindow": choice("in-tx"),
                "risk": score(3, 4), "dependencyType": choice("price-feed")}.get(name)

    keyed(answer)
    deps = _reads(read_repo)
    deps[0].validationFound = True  # the regex shape #1825 produced
    _jev_external_reads(deps, read_repo, out)
    d = deps[0]
    assert d.validationFound is False
    assert d.jev["validationFound"]["heuristicValue"] is True
    assert d.temporalWindow == "in-tx" and d.risk == "critical"
    assert set(_jev_ids(d.jev)) <= _recorded(out)


def test_2_5_low_confidence_keeps_regex_labels(keyed, read_repo, out):
    from audit_core.phases.p2_threat_modeling.environment_audit import _jev_external_reads

    keyed()
    deps = _reads(read_repo)
    before = (deps[0].dependencyType, deps[0].temporalWindow, deps[0].risk, deps[0].validationFound)
    _jev_external_reads(deps, read_repo, out)
    d = deps[0]
    assert (d.dependencyType, d.temporalWindow, d.risk, d.validationFound) == before
    assert d.jev["risk"]["heuristicValue"] == before[2]


# ── 2.6 weird-ERC20 assumptions the token code depends on (#3749) ──────────

SAFE_SOL = """\
pragma solidity ^0.8.0;
contract S {
    using SafeERC20 for IERC20;
    mapping(address => bool) public whitelisted;
    function deposit(IERC20 t, uint256 amount) external {
        require(whitelisted[address(t)]);
        uint256 before = t.balanceOf(address(this));
        t.safeTransferFrom(msg.sender, address(this), amount);
        credit[msg.sender] += t.balanceOf(address(this)) - before;
    }
}
"""


def _run_env(repo, out, existing=None):
    from audit_core.phases.p2_threat_modeling.environment_audit import run_environment_audit

    vf = {"tokenCompatibilityMatrix": [{"function": "deposit", "file": "src/S.sol"}]}
    return run_environment_audit(repo, {"ercsDetected": ["ERC-20"]}, {}, vf, {}, {},
                                 existing or {}, output_dir=out, skip_tools=True).to_dict()


@pytest.fixture
def safe_repo(tmp_path):
    r = tmp_path / "s"
    (r / "src").mkdir(parents=True)
    (r / "src" / "S.sol").write_text(SAFE_SOL)
    return r


def _weird(tm):
    from audit_core.phases.p2_threat_modeling.environment_audit import _WEIRD_ERC20_BEHAVIOURS

    texts = {a for _b, a, _c in _WEIRD_ERC20_BEHAVIOURS}
    return [a for a in tm["environmentAssumptions"] if a["assumption"] in texts]


def test_2_6_keyless_emits_all_twelve(keyless, safe_repo, out):
    tm = _run_env(safe_repo, out)
    assert len(_weird(tm)) == 12
    assert _no_jev_anywhere(tm)


def test_2_6_suppressed_assumptions_are_recorded_not_lost(keyed, safe_repo, out):
    handled = {"fee-on-transfer", "missing-return-values", "multiple-entry-points",
               "rebasing", "blocklist"}
    fake = keyed(lambda s, n, q: noul(0.05) if n in handled else
                 (noul(0.9) if q["type"] == "noul" else None))
    tm = _run_env(safe_repo, out)
    weird = _weird(tm)
    assert len(weird) < 12
    sup = tm["jev"]["suppressedAssumptions"]
    assert len(weird) + len(sup) == 12
    assert all(s["decisionId"] in _recorded(out) for s in sup)
    # the twelve questions went in one request
    assert sum(1 for _s, q in fake.calls if "fee-on-transfer" in q) == 1


# ── 2.7 the six STRIDE cells per boundary (#3755) ──────────────────────────

VIEW_SOL = """\
pragma solidity ^0.8.0;
contract Lens {
    uint256 public totalValue;
    function readValue() external view returns (uint256) { return totalValue; }
}
"""


def _view_boundary():
    return {"name": "Lens readValue view", "crossingData": "reads state value data",
            "validation": "", "assumptions": [], "riskLevel": "low"}


def test_2_7_keyless_unchanged(keyless, repo):
    from audit_core.phases.p2_threat_modeling.threat_tooling import run_stride_matrix

    plain, _ = run_stride_matrix([_view_boundary()])
    with_repo, _ = run_stride_matrix([_view_boundary()], repo=repo, output_dir=None)
    assert plain == with_repo
    assert any(c.name.endswith("tampering") for c in plain)
    assert all(not c.jev for c in plain)


def test_2_7_read_only_boundary_is_not_tampering(keyed, tmp_path, out):
    from audit_core.phases.p2_threat_modeling.threat_tooling import run_stride_matrix

    r = tmp_path / "v"
    (r / "src").mkdir(parents=True)
    (r / "src" / "Lens.sol").write_text(VIEW_SOL)

    def answer(state, name, q):
        only_views = all(" view " in f["function"] for f in state.get("functions", []))
        if name == "tampering":
            return noul(0.05 if only_views and state.get("functions") else 0.9)
        return None

    keyed(answer)
    clusters, _ = run_stride_matrix([_view_boundary()], repo=r, output_dir=out)
    assert not any(c.name.endswith("tampering") for c in clusters)
    for c in clusters:
        if c.jev:
            assert c.jev["stride"]["decisionId"] in _recorded(out)


def test_2_7_model_cells_carry_ids_through_threat_tooling(keyed, repo, out):
    from audit_core.phases.p2_threat_modeling.threat_tooling import run_threat_tooling

    keyed(lambda s, n, q: noul(0.95) if n == "spoofing" else None)
    tm = run_threat_tooling(repo, {}, {"trustBoundaries": [_view_boundary()]},
                            output_dir=out, skip_tools=True).to_dict()
    spoof = [c for c in tm["riskClusters"] if c["name"].endswith("spoofing")]
    assert spoof and spoof[0]["jev"]["stride"]["heuristicValue"] is False
    assert set(_jev_ids(tm)) <= _recorded(out)


# ── 2.8 shared protocol-type answer selects the tree templates (#3762) ─────

# The #3313 shape: the keyword pass reads the fingerprint category as
# governance, the target is a bridge.
GOV_FP = {"category": "governance", "ercsDetected": []}


def _record_protocol_type(keyed, out, probs: dict, conf: float = 0.9):
    from audit_core.jev_questions import PROTOCOL_TYPE

    top = max(probs, key=probs.get)
    keyed(lambda s, n, q: {"type": "choice", "choice": top, "confidence": conf,
                           "probabilities": probs} if n == "protocolType" else None)
    jev.ask({"code": "contract Bridge {}"}, {"protocolType": PROTOCOL_TYPE},
            output_dir=out.parent, phase="p0",
            consumer="p0_scoping/target-profile.json#protocolType")


def test_2_8_keyless_selection_unchanged(keyless, out):
    from audit_core.phases.p2_threat_modeling.threat_tooling import build_attack_trees

    plain = build_attack_trees(GOV_FP, {})
    with_dir = build_attack_trees(GOV_FP, {}, output_dir=out)
    assert [t.id for t in plain] == [t.id for t in with_dir]
    assert any(t.protocolType == "governance" for t in plain)
    assert all(not t.jev for t in with_dir)


def test_2_8_no_upstream_answer_is_unchanged(keyed, out):
    from audit_core.phases.p2_threat_modeling.threat_tooling import build_attack_trees

    fake = keyed()
    trees = build_attack_trees(GOV_FP, {}, output_dir=out)
    assert any(t.protocolType == "governance" for t in trees)
    assert fake.calls == []  # 2.8 reads; it never asks


def test_2_8_upstream_choice_drops_the_governance_tree(keyed, out):
    from audit_core.phases.p2_threat_modeling.threat_tooling import build_attack_trees

    probs = {"bridge": 0.92, "governance": 0.02, "vault": 0.01}
    _record_protocol_type(keyed, out, probs)
    trees = build_attack_trees(GOV_FP, {}, output_dir=out)
    types = {t.protocolType for t in trees}
    assert "governance" not in types
    assert "bridge" in types
    bridge = next(t for t in trees if t.protocolType == "bridge")
    assert bridge.jev["protocolType"]["heuristicValue"] is False
    assert bridge.jev["protocolType"]["decisionId"] in _recorded(out)


def test_2_8_unconfident_choice_does_not_drop(keyed, out):
    from audit_core.phases.p2_threat_modeling.threat_tooling import build_attack_trees

    _record_protocol_type(keyed, out, {"lending": 0.4, "governance": 0.2}, conf=0.4)
    trees = build_attack_trees(GOV_FP, {}, output_dir=out)
    assert any(t.protocolType == "governance" for t in trees)


# ── 2.9 / 2.10 / 2.11 one request per attack-tree leaf (#3770 #3775 #3778) ─

VAULT_FP = {"category": "vault", "ercsDetected": ["ERC-4626"]}

PLAIN_VAULT = """\
pragma solidity ^0.8.0;
contract V {
    function deposit(uint256 assets) external returns (uint256 shares) {
        shares = totalSupply == 0 ? assets : assets * totalSupply / totalAssets();
    }
}
"""

GUARDED_VAULT = """\
pragma solidity ^0.8.0;
contract V {
    function _decimalsOffset() internal pure returns (uint8) { return 6; }
    function deposit(uint256 assets) external returns (uint256 shares) {
        shares = assets * (totalSupply + 10 ** _decimalsOffset()) / (totalAssets() + 1);
    }
}
"""

INFLATION = "First depositor inflation attack"


def _vault_repo(tmp_path, name, src):
    r = tmp_path / name
    (r / "src").mkdir(parents=True)
    (r / "src" / "V.sol").write_text(src)
    return r


def _leaf(trees, goal):
    from audit_core.phases.p2_threat_modeling.threat_tooling import _iter_leaves

    for t in trees:
        for leaf in _iter_leaves(t.root):
            if leaf.goal == goal:
                return t, leaf
    raise AssertionError(goal)


def _feasibility_by_guard(state, name, q):
    if name == "feasibility":
        guarded = any("_decimalsOffset" in f["function"] for f in state.get("functions", []))
        return score(0 if guarded else 2, 3)
    return None


def test_2_9_keyless_trees_unchanged(keyless, tmp_path, out):
    from audit_core.phases.p2_threat_modeling.threat_tooling import build_attack_trees

    r = _vault_repo(tmp_path, "p", PLAIN_VAULT)
    plain = build_attack_trees(VAULT_FP, {})
    with_repo = build_attack_trees(VAULT_FP, {}, output_dir=out, repo=r)
    assert plain == with_repo
    assert _leaf(plain, INFLATION)[1].feasibility == "high"


def test_2_9_guarded_vault_scores_the_inflation_leaf_lower(keyed, tmp_path, out):
    from audit_core.phases.p2_threat_modeling.threat_tooling import build_attack_trees

    keyed(_feasibility_by_guard)
    plain = build_attack_trees(VAULT_FP, {}, output_dir=out,
                               repo=_vault_repo(tmp_path, "p", PLAIN_VAULT))
    jev_state.reset_memo()
    guarded = build_attack_trees(VAULT_FP, {}, output_dir=out,
                                 repo=_vault_repo(tmp_path, "g", GUARDED_VAULT))
    rank = {"low": 0, "medium": 1, "high": 2}
    _t, p_leaf = _leaf(plain, INFLATION)
    g_tree, g_leaf = _leaf(guarded, INFLATION)
    assert rank[g_leaf.feasibility] < rank[p_leaf.feasibility]
    assert g_leaf.jev["feasibility"]["heuristicValue"] == "high"
    assert g_leaf.jev["feasibility"]["decisionId"] in _recorded(out)
    # the rollup is the unchanged min/max over the scored leaves
    import copy

    from audit_core.phases.p2_threat_modeling.threat_tooling import _rollup_feasibility

    root = copy.deepcopy(g_tree.root)
    assert _rollup_feasibility(root) == g_tree.root.feasibility


def test_2_10_boundary_text_naming_a_missing_guard_does_not_mitigate(keyed, tmp_path, out):
    from audit_core.phases.p2_threat_modeling.threat_tooling import build_attack_trees

    tm = {"trustBoundaries": [{
        "name": "Vault share accounting",
        "validation": "first depositor inflation attack prevented by virtual shares check",
    }]}
    r = _vault_repo(tmp_path, "p", PLAIN_VAULT)
    # the word-overlap heuristic marks the leaf mitigated (heuristicValue below)
    keyed(lambda s, n, q: noul(0.05) if n == "mitigated" else None)
    trees = build_attack_trees(VAULT_FP, tm, output_dir=out, repo=r)
    _t, leaf = _leaf(trees, INFLATION)
    assert leaf.mitigated is False and leaf.mitigatedBy == ""
    assert leaf.jev["mitigated"]["heuristicValue"] is True
    assert leaf.jev["mitigated"]["heuristicMitigatedBy"] == "Vault share accounting"


def test_2_10_model_yes_sets_mitigated_by_with_id(keyed, tmp_path, out):
    from audit_core.phases.p2_threat_modeling.threat_tooling import build_attack_trees

    tm = {"trustBoundaries": [{"name": "Vault share accounting", "validation": "x"}]}

    def answer(s, n, q):
        if n == "mitigated":
            return noul(0.95)
        if n == "mitigatedBy":
            return choice("Vault share accounting")
        return None

    keyed(answer)
    trees = build_attack_trees(VAULT_FP, tm, output_dir=out,
                               repo=_vault_repo(tmp_path, "g", GUARDED_VAULT))
    _t, leaf = _leaf(trees, INFLATION)
    assert leaf.mitigated and leaf.mitigatedBy == "Vault share accounting"
    assert leaf.jev["mitigatedBy"]["decisionId"] in _recorded(out)


FLASH_GOAL = "Acquire majority voting power to pass a malicious proposal"


def test_2_11_keyless_hypotheses_unchanged(keyless):
    from audit_core.models import AttackTree, AttackTreeNode
    from audit_core.phases.p2_threat_modeling.threat_tooling import derive_threat_hypotheses

    tree = AttackTree(id="t", protocolType="governance", root=AttackTreeNode(
        goal="root", children=[AttackTreeNode(goal=FLASH_GOAL, type="LEAF", feasibility="low")]))
    assert derive_threat_hypotheses([tree]) == derive_threat_hypotheses([tree], {})


def test_2_11_flash_loanable_is_decided_by_the_model_with_an_id(keyed, tmp_path, out):
    from audit_core.phases.p2_threat_modeling.threat_tooling import run_threat_tooling

    def answer(s, n, q):
        return {"flashLoanable": noul(0.95), "weakestActor": choice("anonymous-eoa"),
                "testStrategy": choice("fuzz"), "profitability": choice("profitable")}.get(n)

    keyed(answer)
    fp = {"category": "governance"}
    tm = run_threat_tooling(_vault_repo(tmp_path, "p", PLAIN_VAULT), {}, {}, output_dir=out,
                            skip_tools=True, fingerprint=fp).to_dict()
    hyps = [h for h in tm["hypotheses"] if isinstance(h, dict) and h.get("jev")]
    assert hyps
    for h in hyps:
        assert h["jev"]["flashLoanable"]["decisionId"] in _recorded(out)
        assert h["weakestActor"] == "anonymous-eoa" and h["testStrategy"] == "fuzz"
        assert "heuristicValue" in h["jev"]["weakestActor"]


def test_2_11_low_confidence_keeps_the_ladders(keyed, out):
    from audit_core.models import AttackTree, AttackTreeNode
    from audit_core.phases.p2_threat_modeling.threat_tooling import (
        _ask_leaf_answers,
        derive_threat_hypotheses,
    )

    keyed()
    tree = AttackTree(id="t", protocolType="governance", root=AttackTreeNode(
        goal="root", children=[AttackTreeNode(goal=FLASH_GOAL, type="LEAF", feasibility="low")]))
    answers = _ask_leaf_answers([tree], [], {}, out.parent, out)
    assert answers
    with_model = derive_threat_hypotheses([tree], answers)[0]
    plain = derive_threat_hypotheses([tree])[0]
    for f in ("testStrategy", "weakestActor", "profitability", "feasibility"):
        assert getattr(with_model, f) == getattr(plain, f)


# ── 2.12 does fixing guard G close finding F? (#3782) ──────────────────────


def _cutset_and_findings():
    from audit_core.phases.p2_threat_modeling.mitigation_cutset import build_cut_set
    from tests.test_p2_optimizers import _scenarios, _scn

    paths = _scenarios(
        _scn("SCN-001", ["reentrant settleAuction callback"], "high"),
        _scn("SCN-002", ["unbounded fee accrual floors ibRatio"], "low"),
        _scn("SCN-003", ["Storage slot collision after upgrade (shifted layout)"]),
    )
    findings = {"findings": [
        {"id": "H-01", "title": "settleAuction is reentrant",
         "description": "the callback re-enters settleAuction"},
        {"id": "H-02", "title": "fee accrual floors ibRatio to zero",
         "description": "unbounded accrual"},
    ]}
    return build_cut_set(paths).to_dict(), findings


def test_2_12_keyless_fix_order_unchanged(keyless, repo, tmp_path):
    from audit_core.phases.p2_threat_modeling.mitigation_cutset import remediation_priority

    cut, findings = _cutset_and_findings()
    p9 = tmp_path / "audit-output" / "p9_remediation"
    assert (remediation_priority(cut, findings=findings)
            == remediation_priority(cut, findings=findings, repo=repo, output_dir=p9))


def test_2_12_model_no_drops_a_join_and_records_it(keyed, repo, tmp_path, reference_logos):
    from audit_core.phases.p2_threat_modeling.mitigation_cutset import remediation_priority

    def answer(state, name, q):
        # Since #3819 every finding is asked about every guard, so the stub
        # answers per pair: only the reentrancy guard closes H-01.
        fid = state.get("finding", {}).get("id")
        reentrancy_guard = "settleAuction" in q.get("instructions", "")
        return noul(0.95) if fid == "H-01" and reentrancy_guard else noul(0.05)

    keyed(answer)
    cut, findings = _cutset_and_findings()
    p9 = tmp_path / "audit-output" / "p9_remediation"
    order, notes = remediation_priority(cut, findings=findings, repo=repo, output_dir=p9)
    ids = [fid for row in order for fid in row["findingIds"]]
    assert ids == ["H-01"]
    assert "close none of this audit's findings" in notes
    row = order[0]
    assert row["jev"]["joins"]["H-01"]["decisionId"] in _recorded(p9)
    recs = jev.load_decisions(p9)["decisions"]
    assert all(r["consumer"].startswith("p9_remediation/remediation.json#") for r in recs)


def test_2_12_unsure_keeps_the_token_join(keyed, repo, tmp_path):
    from audit_core.phases.p2_threat_modeling.mitigation_cutset import remediation_priority

    keyed()  # 0.5 everywhere
    cut, findings = _cutset_and_findings()
    p9 = tmp_path / "audit-output" / "p9_remediation"
    plain, _ = remediation_priority(cut, findings=findings)
    with_model, _ = remediation_priority(cut, findings=findings, repo=repo, output_dir=p9)
    assert [r["findingIds"] for r in with_model] == [r["findingIds"] for r in plain]


# ── 2.13 adversary plausibility per lens precondition (#3787) ──────────────


def _adv(actors, value_flow, out):
    from audit_core.phases.p2_threat_modeling.adversary_hypotheses import (
        run_adversary_hypotheses,
    )

    return run_adversary_hypotheses(Path("."), actors={"actors": actors},
                                    value_flow=value_flow, output_dir=out)


JOINT = [{"name": "operator", "trustLevel": "trusted", "powers": ["withdrawTo"]},
         {"name": "guardian", "trustLevel": "trusted", "powers": ["approveWithdraw"]}]
APART = [{"name": "operator", "trustLevel": "trusted", "powers": ["setFee"]},
         {"name": "guardian", "trustLevel": "trusted", "powers": ["pause"]}]


def _custody_answer(state, name, q):
    # stub: the "shared value surface" precondition holds only when the two
    # actors' powers together reach custody
    powers = {p for a in state["actors"] for p in a.get("powers", [])}
    joint = {"withdrawTo", "approveWithdraw"} <= powers
    if state["hypothesis"]["lens"] == "collusion" and name == "pre1":
        return noul(0.9 if joint else 0.1)
    return noul(0.8)


def test_2_13_keyless_unchanged(keyless, out):
    res = _adv(JOINT, {}, out)
    assert _no_jev_anywhere(res)
    collusion = [h for h in res["hypotheses"] if h["lens"] == "collusion"]
    assert collusion and all(h["plausibility"] == 0.67 for h in collusion)


def test_2_13_collusion_plausibility_follows_joint_custody(keyed, out):
    keyed(_custody_answer)
    joint = _adv(JOINT, {}, out)
    apart = _adv(APART, {}, out)

    def plaus(res):
        return {h["plausibility"] for h in res["hypotheses"] if h["lens"] == "collusion"}

    assert plaus(joint) != plaus(apart)
    assert max(plaus(joint)) > max(plaus(apart))
    h = next(h for h in joint["hypotheses"] if h["lens"] == "collusion")
    assert h["jev"]["plausibility"]["heuristicValue"] == 0.67
    assert len(h["jev"]["plausibility"]["preconditions"]) == 3
    assert set(_jev_ids(joint)) <= _recorded(out)
    assert h["score"] == round(h["estProfit"] * h["plausibility"], 4)


# ── 2.14 / 2.15 one priority Score per entry point (#3792, #3798) ──────────


def _surface():
    return {"attackSurface": [{"target": t, "rationale": "", "priority": ""}
                              for t in ("previewDeposit", "deposit", "setFee", "rescue")]}


SELECTOR_FP = {"structuralFingerprints": [
    {"functionBoundaries": [{"name": "", "selector": "1feeab12"}]}]}


def _plan(repo, out, fp=None):
    from audit_core.phases.p2_threat_modeling.review_planning import run_review_planning

    return run_review_planning(repo, fp or {}, {}, _surface(), {}, output_dir=out,
                               skip_tools=True).to_dict()["reviewQueue"]


def _by_body(state, name, q):
    body = state["function"]
    if " view " in body:
        return score(0, 4)
    if "onlyOwner" in body:
        return score(1, 4)
    return score(3, 4)


def test_2_14_keyless_queue_unchanged(keyless, repo, out):
    from audit_core.phases.p2_threat_modeling.review_planning import (
        _build_review_queue,
        _extract_entry_points,
    )

    q = _plan(repo, out)
    expected = _build_review_queue(_extract_entry_points(_surface(), {}), [], [])
    assert [(e["priority"], e["entryPoint"]) for e in q] == [
        (e.priority, e.entryPoint) for e in expected]
    assert _no_jev_anywhere(q)


def test_2_14_preview_is_not_critical_and_queue_orders_by_score(keyed, repo, out):
    keyed(_by_body)
    q = _plan(repo, out)
    by = {e["entryPoint"]: e for e in q}
    assert by["previewDeposit"]["priority"] != 1
    assert by["deposit"]["priority"] == 1
    assert by["setFee"]["priority"] == 3  # keyword "fee" made it critical
    assert by["setFee"]["jev"]["priority"]["heuristicValue"] == 1
    assert q[0]["entryPoint"] == "deposit"
    assert set(_jev_ids(q)) <= _recorded(out)


def test_2_14_selector_only_entry_is_not_tiered(keyed, repo, out):
    keyed(lambda s, n, q: score(3, 4))
    q = _plan(repo, out, SELECTOR_FP)
    sel = next(e for e in q if e["entryPoint"].startswith("0x"))
    assert sel["priority"] == 3 and not sel.get("jev")


def test_2_15_drivers_ride_in_the_same_request(keyed, repo, out):
    from audit_core.phases.p2_threat_modeling.review_planning import run_review_planning

    fake = keyed(lambda s, n, q: score(2, 4))
    surface = {**_surface(), "testCoverage": {"untestedCriticalPaths": ["deposit"]}}
    run_review_planning(repo, {}, {}, surface, {}, output_dir=out, skip_tools=True)
    states = {s["entryPoint"]: s for s, _q in fake.calls}
    assert states["deposit"]["drivers"]["untested"] is True
    assert states["setFee"]["drivers"]["untested"] is False
    # one Score per entry, never a second request for the drivers
    assert len(fake.calls) == len(states)


def test_2_15_low_confidence_keeps_the_heuristic_order(keyed, repo, out):
    from audit_core.phases.p2_threat_modeling.review_planning import (
        _build_review_queue,
        _extract_entry_points,
    )

    # Every answer below the bar and all of equal value: the tiers stay the
    # keyword tiers and the order within a tier stays the heuristic order.
    keyed(lambda s, n, q: score(3, 4, conf=0.3))
    q = _plan(repo, out)
    expected = _build_review_queue(_extract_entry_points(_surface(), {}), [], [])
    assert [(e["priority"], e["entryPoint"]) for e in q] == [
        (e.priority, e.entryPoint) for e in expected]
    assert all(e["jev"]["priority"]["heuristicValue"] == e["priority"] for e in q if e.get("jev"))
