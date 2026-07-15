"""Regression tests for the Phase 4 file-review fixes.

Each test pins a specific defect found while reviewing the seven
``p4_manual_review`` modules, so the corrected behaviour can't silently regress.
Grouped by the module under test.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.phases.p4_manual_review import automated_review_prep as arp
from audit_core.phases.p4_manual_review import manual_findings as mf
from audit_core.phases.p4_manual_review import semi_automated_review as sar
from audit_core.phases.p4_manual_review.async_composition_review import (
    run_async_composition_review,
)
from audit_core.phases.p4_manual_review.business_logic_review import (
    run_business_logic_review,
)
from audit_core.phases.p4_manual_review.finding_proposals import (
    prepare_finding_proposal_tasks,
)
from audit_core.phases.p4_manual_review.lifecycle_review import run_lifecycle_review
from audit_core.phases.p4_manual_review.semi_automated_review import (
    _contract_files,
    extract_accounting_equations,
)


def _write_sol(repo: Path, rel: str, body: str) -> None:
    p = repo / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(body)


# ── lifecycle_review ─────────────────────────────────────────────────────


def test_lifecycle_pending_state_is_not_terminal():
    # An entry-only request/pending state is a stuck-fund hazard (no-exit/high),
    # not an intended terminal end state — the terminal stem must not win.
    surf = {"lifecycle": [
        {"state": "RedeemPending", "entryFunctions": ["requestRedeem"], "exitFunctions": []},
        {"state": "CancelRequested", "entryFunctions": ["requestCancel"], "exitFunctions": []},
    ]}
    items = {i["state"]: i for i in run_lifecycle_review(surf)["items"]}
    assert items["RedeemPending"]["hazard"] == "no-exit"
    assert items["RedeemPending"]["severity"] == "high"
    assert items["CancelRequested"]["severity"] == "high"


def test_lifecycle_genuine_terminal_still_terminal():
    surf = {"lifecycle": [
        {"state": "Closed", "entryFunctions": ["close"], "exitFunctions": []},
        {"state": "Settled", "entryFunctions": ["settle"], "exitFunctions": []},
    ]}
    items = {i["state"]: i for i in run_lifecycle_review(surf)["items"]}
    assert items["Closed"]["hazard"] == "terminal-state"
    assert items["Closed"]["severity"] == "informational"
    assert items["Settled"]["hazard"] == "terminal-state"


def test_lifecycle_string_entry_functions_not_split_per_char():
    surf = {"lifecycle": [{"state": "Open", "entryFunctions": "open", "exitFunctions": ["close"]}]}
    item = run_lifecycle_review(surf)["items"][0]
    assert item["entryFunctions"] == ["open"]


@pytest.mark.parametrize("bad", [
    {"lifecycle": 5},
    {"lifecycle": [{"state": "X", "entryFunctions": 5, "exitFunctions": []}]},
    {"lifecycle": [{"state": "X", "entryFunctions": [], "exitFunctions": True}]},
])
def test_lifecycle_malformed_input_does_not_crash(bad):
    assert "items" in run_lifecycle_review(bad)


# ── async_composition_review ─────────────────────────────────────────────


@pytest.mark.parametrize("bad", [
    {"asyncBoundaries": 5},
    {"asyncBoundaries": [{"pattern": "p", "files": 5}]},
    {"asyncBoundaries": [{"pattern": "p"}], "invariants": 7, "lifecycle": 9},
])
def test_async_malformed_input_does_not_crash(bad):
    assert "items" in run_async_composition_review(bad)


# ── business_logic_review ────────────────────────────────────────────────


def test_business_logic_stopword_only_precondition_not_flagged_missing(tmp_path):
    # "amount > 0" tokenises to nothing checkable; with a require(amount > 0) in
    # code the flow must read enforced, not unenforced/high.
    _write_sol(tmp_path, "src/V.sol",
               "contract V { function deposit(uint256 amount) external {"
               " require(amount > 0); emit Deposited(amount); } }")
    tm = {"flowSpecs": [{"flow": "deposit",
                         "preconditions": ["amount > 0"],
                         "events": ["Deposited"]}]}
    flow = next(i for i in run_business_logic_review({}, threat_model=tm, repo=tmp_path)["items"]
                if i["category"] == "flow-conformance")
    assert flow["status"] == "enforced"


def test_business_logic_declared_but_unemitted_event_is_unenforced(tmp_path):
    # An `event Settled(...)` *declaration* with no `emit` must not satisfy the
    # events layer.
    _write_sol(tmp_path, "src/V.sol",
               "contract V { event Settled(address a);"
               " function close() external { total += 1; } }")
    tm = {"flowSpecs": [{"flow": "close",
                         "stateTransitions": ["total"],
                         "events": ["Settled"]}]}
    flow = next(i for i in run_business_logic_review({}, threat_model=tm, repo=tmp_path)["items"]
                if i["category"] == "flow-conformance")
    assert flow["status"] == "unenforced"
    assert "events" in flow["reviewerPrompt"]


def test_business_logic_mock_dir_source_excluded(tmp_path):
    # A mock's `require`/`emit` must not enforce a production flow.
    _write_sol(tmp_path, "src/V.sol",
               "contract V { function close() external { total += 1; } }")
    _write_sol(tmp_path, "src/mocks/MockV.sol",
               "contract MockV { function close() external {"
               " require(msg.sender == owner); emit Closed(); } }")
    tm = {"flowSpecs": [{"flow": "close",
                         "preconditions": ["only owner"],
                         "events": ["Closed"]}]}
    flow = next(i for i in run_business_logic_review({}, threat_model=tm, repo=tmp_path)["items"]
                if i["category"] == "flow-conformance")
    assert flow["status"] == "unenforced"


@pytest.mark.parametrize("kwargs", [
    {"invariants": {"accounting": 5}},
    {"invariants": {}, "recon": {"specDrift": 5}},
    {"invariants": {}, "threat_model": {"flowSpecs": 5, "specDriftFindings": 9}},
    {"invariants": 5, "recon": 6, "threat_model": 7},
])
def test_business_logic_malformed_input_does_not_crash(kwargs):
    inv = kwargs.pop("invariants", None)
    assert "items" in run_business_logic_review(inv, **kwargs)


# ── manual_findings (persistence) ────────────────────────────────────────


def test_manual_findings_save_is_atomic_no_tmp_leftover(tmp_path):
    add = mf.add_finding(tmp_path, title="Reentrancy", file="V.sol", line=10)
    assert (tmp_path / "findings.json").exists()
    assert not (tmp_path / "findings.json.tmp").exists()
    # File round-trips as valid JSON with the finding present.
    data = json.loads((tmp_path / "findings.json").read_text())
    assert data["findings"][0]["title"] == "Reentrancy"
    assert len(add.findings) == 1


def test_manual_findings_load_rejects_non_object_json(tmp_path):
    # A valid-but-wrong-shape findings.json (top-level list) must be treated like
    # corruption: backed up and raised, never silently rebuilt from {}.
    path = tmp_path / "findings.json"
    path.write_text("[]")
    with pytest.raises(ValueError):
        mf._load(path)
    assert (tmp_path / "findings.json.corrupt").exists()


def test_manual_findings_null_id_does_not_crash(tmp_path):
    # A present-but-null id on an existing record must not abort _next_id.
    path = tmp_path / "findings.json"
    path.write_text(json.dumps({"findings": [{"id": None, "title": "x"}]}))
    res = mf.add_finding(tmp_path, title="New", file="A.sol", line=1)
    assert any(f.title == "New" for f in res.findings)


# ── finding_proposals ────────────────────────────────────────────────────


def test_finding_proposals_non_numeric_final_priority_does_not_crash():
    review_prep = {"synthesisLeads": [{"entryPoint": "withdraw", "finalPriority": "high"}]}
    out = prepare_finding_proposal_tasks(review_prep, {})
    leads = [t for t in out["tasks"] if t["kind"] == "lead"]
    assert leads and leads[0]["priority"] == 0


# ── automated_review_prep ────────────────────────────────────────────────


def test_auth_rs_window_does_not_leak_neighbour_require_auth(tmp_path):
    _write_sol(tmp_path, "src/lib.rs",
               "pub fn withdraw(env: Env, amount: i128) {\n"
               "    set_balance(&env, amount);\n"
               "}\n"
               "pub fn set_admin(env: Env, admin: Address) {\n"
               "    admin.require_auth();\n"
               "}\n")
    mods = {e.function: e.modifiers for e in arp._auth_rs(tmp_path)}
    assert mods["withdraw"] == []            # unguarded — must NOT show require_auth
    assert mods["set_admin"] == ["require_auth"]


def test_auth_py_comment_in_signature_tail_is_not_a_modifier(tmp_path):
    _write_sol(tmp_path, "src/F.sol",
               "contract F { uint fee;\n"
               " function setFee(uint256 f) external /* TODO onlyOwner */ { fee = f; } }")
    setfee = [e for e in arp._auth_py(tmp_path, arp._sol_dirs(tmp_path)) if e.function == "setFee"]
    assert len(setfee) == 1
    assert setfee[0].modifiers == []          # unguarded writer, no fabricated onlyOwner


def test_native_transfer_not_double_labelled_on_erc20_transfer():
    import re
    labels = [lbl for pat, lbl in arp._TRANSFER_PATTERNS
              if re.search(pat, "token.transfer(to, amount);")]
    assert "native-transfer" not in labels
    assert "ERC20-transfer" in labels
    # A genuine single-arg native transfer still labels.
    native = [lbl for pat, lbl in arp._TRANSFER_PATTERNS
              if re.search(pat, "payable(msg.sender).transfer(amount);")]
    assert "native-transfer" in native


@pytest.mark.parametrize("synth", [
    {"reviewPriorityQueue": ["withdraw", {"entryPoint": "f"}]},
    {"reviewPriorityQueue": 5},
    5,
])
def test_extract_synthesis_leads_tolerates_malformed_queue(synth):
    assert isinstance(arp._extract_synthesis_leads(synth), list)


# ── semi_automated_review ────────────────────────────────────────────────


def test_rounding_scan_catches_paren_denominator_and_ignores_comments(tmp_path):
    _write_sol(tmp_path, "src/V.sol",
               "contract V { uint256 totalAssets;\n"
               " function f(uint a) public {\n"
               "   uint s = a * totalSupply / (totalAssets + 1);\n"   # paren denom — must catch
               "   uint z = getX();   // divide it later a / b\n"     # comment — must NOT catch
               " } }")
    eqs = extract_accounting_equations(tmp_path)
    rounding = [r for e in eqs for r in e.suspiciousRounding]
    assert any("totalAssets + 1" in r for r in rounding)
    assert not any("divide it later" in r for r in rounding)


def test_contract_files_excludes_mocks(tmp_path):
    _write_sol(tmp_path, "src/Vault.sol", "contract Vault {}")
    _write_sol(tmp_path, "src/mocks/MockVault.sol", "contract MockVault {}")
    _write_sol(tmp_path, "test/VaultTest.sol", "contract VaultTest {}")
    found = {p.name for p in _contract_files(tmp_path, "Vault", is_soroban=False)}
    assert "Vault.sol" in found
    assert "MockVault.sol" not in found
    assert "VaultTest.sol" not in found


def test_mev_scan_skips_bodyless_interface_and_abstract(tmp_path):
    # Interface / abstract *declarations* have no body to protect and must not be
    # flagged missingProtection; only the concrete implementation should surface.
    # Both the single-line and multi-line declaration forms must be skipped.
    _write_sol(tmp_path, "src/Mix.sol",
               "interface IThing { function swap(uint a) external returns (uint); }\n"
               "abstract contract Base {\n"
               "    function redeem(uint a) external virtual;\n"
               "}\n"
               "contract Real { function swap(uint a) external { pool.doSwap(a); } }\n")
    surfaces = sar.detect_mev_surfaces(tmp_path)
    assert [s.function for s in surfaces] == ["swap"]
    assert surfaces[0].line == 5  # the concrete Real.swap, not the interface/abstract


@pytest.mark.parametrize("call", [
    lambda: sar.aggregate_coverage_gaps(phase3_synthesis={"reviewPriorityQueue": None}),
    lambda: sar.aggregate_coverage_gaps(phase3_synthesis={"reviewPriorityQueue": ["astr"]}),
    lambda: sar.aggregate_coverage_gaps(phase3_synthesis={"uncoveredRiskClusters": None}),
    lambda: sar.aggregate_coverage_gaps(triage={"suspicious": None, "confirmedLeads": None}),
    lambda: sar.aggregate_coverage_gaps(threat_model={"riskClusters": None}),
    lambda: sar._infer_relevant_objectives("V", {"riskClusters": None}, None),
    lambda: sar._infer_relevant_objectives(
        "V", {}, None,
        phase3_synthesis={"custodyLeadCrossRef": [{"file": "V", "findings": [{"detector": None}]}]}),
    lambda: sar._infer_relevant_objectives(
        "V", {}, None, phase3_synthesis={"reviewPriorityQueue": ["V.swap"]}),
    lambda: sar._pass1_token_flow_conservation(
        Path("."), [{"contractsCrossed": None}, "notadict"], False),
])
def test_semi_automated_malformed_upstream_does_not_crash(call):
    # A present-but-null / wrong-typed upstream field must not abort the 4B run.
    call()


def test_generate_fuzz_scaffolds_null_invariant_fields_no_crash(tmp_path):
    (tmp_path / "src").mkdir()
    sar.generate_fuzz_scaffolds(
        tmp_path,
        {"accounting": [{"id": "A1", "description": None, "related": None}], "authorization": 5},
        skip_tools=True,
    )
