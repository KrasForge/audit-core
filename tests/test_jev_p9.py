"""Phase 9 typed-decision consumers (#3721, children #3757 to #3819).

Every test pins one of three things per issue: (a) the keyless path is
untouched, asserted with a transport that fails the test if it is ever called;
(b) with a stub transport the documented effect appears; (c) the issue's own
acceptance bullets. No test validates a stage by an expected finding appearing:
the stub decides the answer, so what is under test is where the answer lands
and what it may not touch.
"""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from audit_core import jev, jev_questions, jev_state
from audit_core.phases.p9_remediation import jev_p9

# ── stub transport ─────────────────────────────────────────────────────────

Rule = Callable[[str, dict, object], object]


def _answer(q: dict, value: object) -> dict:
    if q["type"] == "noul":
        return {"type": "noul", "noul": float(0.5 if value is None else value)}
    if q["type"] == "choice":
        labels = list(q["criteria"])
        label, conf = (labels[0], 0.5) if value is None else (
            value if isinstance(value, tuple) else (value, 0.9))
        rest = (1 - conf) / max(1, len(labels) - 1)
        return {"type": "choice", "choice": label, "confidence": conf,
                "probabilities": {lab: (conf if lab == label else rest) for lab in labels}}
    n = len(q["criteria"])
    v = float(0 if value is None else value)
    lvl = max(0, min(n - 1, round(v)))
    return {"type": "score", "score": v, "confidence": 0.8,
            "probabilities": {str(i): (0.8 if i == lvl else 0.2 / max(1, n - 1))
                              for i in range(n)}}


class Fake:
    """Answers each question by ``rule(name, wire_question, state)``.

    ``None`` is the undecided default: Noul 0.5, Choice at 0.5 confidence,
    Score 0. A Choice rule may return a label (0.9 confidence) or
    ``(label, confidence)``.
    """

    def __init__(self, rule: Rule | None = None) -> None:
        self.rule = rule or (lambda n, q, s: None)
        self.calls: list[tuple] = []

    def __call__(self, state, questions, model):
        self.calls.append((state, questions))
        return {"model": "jev-test-1",
                "answers": {n: _answer(q, self.rule(n, q, state)) for n, q in questions.items()}}


def _boom(*a, **k):
    raise AssertionError("the transport must not be called without a key")


@pytest.fixture(autouse=True)
def _clean():
    jev_state.reset_memo()
    jev_questions.reset_index()
    jev_p9.reset()
    jev._memo.clear()
    yield
    jev.set_transport(None)
    jev_state.reset_memo()
    jev_questions.reset_index()
    jev_p9.reset()
    jev._memo.clear()


@pytest.fixture
def keyless(monkeypatch):
    monkeypatch.delenv(jev.API_KEY_ENV, raising=False)
    jev.set_transport(_boom)


@pytest.fixture
def keyed(monkeypatch):
    monkeypatch.setenv(jev.API_KEY_ENV, "test-key")

    def install(rule: Rule | None = None) -> Fake:
        fake = Fake(rule)
        jev.set_transport(fake)
        return fake

    return install


def _dump(obj) -> str:
    return json.dumps(obj, sort_keys=True, default=lambda o: getattr(o, "__dict__", str(o)))


def _decision_ids(root: Path) -> set[str]:
    data = jev.load_decisions(root)
    return {d["id"] for d in data["decisions"]}


def _assert_resolves(obj, root: Path) -> None:
    ids = _decision_ids(root)
    carried = list(jev.decision_ids_in(obj))
    assert carried, "a keyed answer must leave a decision id on the record"
    for path, did in carried:
        assert did in ids, f"{path} carries {did}, which jev-decisions.json does not hold"


# ── a git target ───────────────────────────────────────────────────────────

VAULT = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        balances[msg.sender] -= amount;
    }
}
"""

VAULT_FIXED = VAULT.replace(
    """        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        balances[msg.sender] -= amount;""",
    """        balances[msg.sender] -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");""",
)


def _git(repo: Path, *args: str) -> str:
    out = subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)
    return out.stdout.strip()


def _commit(repo: Path, files: dict[str, str], message: str) -> str:
    for rel, text in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)
    return _git(repo, "rev-parse", "--short", "HEAD")


@pytest.fixture
def gitrepo(tmp_path):
    repo = tmp_path / "target"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "t")
    _git(repo, "config", "commit.gpgsign", "false")
    base = _commit(repo, {"src/Vault.sol": VAULT}, "initial vault")
    return repo, base


FINDING = {
    "id": "F-1", "title": "Reentrancy in withdraw", "severity": "High",
    "rootCause": "withdraw sends ETH before it debits the balance",
    "file": "src/Vault.sol", "line": 12,
}


# ── the whole phase, keyless ───────────────────────────────────────────────


def test_keyless_phase_9_asks_nothing_and_writes_no_jev(keyless, gitrepo, tmp_path):
    """9A → tasks → 9B → 9C → autofix with no key: no request, no record, no key."""
    from audit_core.phases.p9_remediation.autofix_patch import run_autofix_patch
    from audit_core.phases.p9_remediation.automated_remediation import (
        run_automated_remediation,
    )
    from audit_core.phases.p9_remediation.fix_verdict_proposals import (
        prepare_rootcause_verdict_tasks,
    )
    from audit_core.phases.p9_remediation.manual_remediation import run_manual_remediation
    from audit_core.phases.p9_remediation.semi_automated_remediation import (
        run_semi_automated_remediation,
    )

    repo, _ = gitrepo
    _commit(repo, {"src/Vault.sol": VAULT_FIX_INDUCES}, "F-1: reorder the debit")
    out = tmp_path / "out" / "p9_remediation"
    findings = {"findings": [FINDING]}
    rem = run_automated_remediation(repo, findings, output_dir=out).to_dict()
    tasks = prepare_rootcause_verdict_tasks(rem, findings, repo=repo, output_dir=out)
    review = run_semi_automated_remediation(repo, rem, findings=findings,
                                            output_dir=out).to_dict()
    final = run_manual_remediation(repo, rem, review, findings=findings,
                                   output_dir=out).to_dict()
    patch = run_autofix_patch(AUTH_REPORT, [("src/Auth.sol", AUTH)], skip_tools=True,
                              decisions_dir=out).to_dict()
    for payload in (rem, tasks, review, final, patch):
        assert '"jev"' not in json.dumps(payload)
    assert rem["fixes"][0]["status"] == "fix-identified"
    assert not jev.decisions_path(out).exists()
    raw = list(out.glob("**/fix-verification*"))
    assert raw and all('"jev"' not in p.read_text() for p in raw)


# ── 9.1 (#3757): match fix commits without the commit message ──────────────


def test_9_1_keyless_unchanged(keyless, gitrepo, tmp_path):
    from audit_core.phases.p9_remediation.automated_remediation import verify_fixes

    repo, _ = gitrepo
    _commit(repo, {"src/Vault.sol": VAULT_FIXED}, "reorder the debit")
    out = tmp_path / "out" / "p9_remediation"
    [v] = verify_fixes(repo, {"findings": [FINDING]}, output_dir=out)
    assert v.status == "no-fix-found"
    assert v.jev == {}
    assert not jev.decisions_path(out).exists()


def test_9_1_commit_without_the_id_is_matched(keyed, gitrepo, tmp_path):
    from audit_core.phases.p9_remediation.automated_remediation import verify_fixes

    repo, base = gitrepo
    fix = _commit(repo, {"src/Vault.sol": VAULT_FIXED}, "reorder the debit")

    def rule(name, q, state):
        is_fix = state["commit"]["hash"] == fix
        return 0.92 if is_fix else 0.05

    keyed(rule)
    out = tmp_path / "out" / "p9_remediation"
    [v] = verify_fixes(repo, {"findings": [FINDING]}, output_dir=out)
    assert v.status == "fix-identified"
    assert v.commitHash == fix
    assert v.rootCauseAddressed is True
    assert v.jev["matchedBy"]["heuristicValue"] == "no-fix-found"
    # The root commit has no parent diff, so only commits that change code are asked.
    assert {row["commit"] for row in v.jev["commitMatch"]} == {fix}
    assert base != fix
    _assert_resolves({"jev": v.jev}, out)


def test_9_1_no_line_finding_is_no_longer_forced_partial(keyed, gitrepo, tmp_path):
    from audit_core.phases.p9_remediation.automated_remediation import verify_fixes

    repo, _ = gitrepo
    fix = _commit(repo, {"src/Vault.sol": VAULT_FIXED}, "F-1: reorder the debit")
    finding = {k: v for k, v in FINDING.items() if k != "line"}
    keyed(lambda n, q, s: 0.9 if s["commit"]["hash"] == fix else 0.1)
    out = tmp_path / "out" / "p9_remediation"
    [v] = verify_fixes(repo, {"findings": [finding]}, output_dir=out)
    assert v.status == "fix-identified" and v.commitHash == fix
    # The heuristic cannot measure a window without a line; the causal answer fills it.
    row = next(r for r in v.jev["commitMatch"] if r["commit"] == fix)
    assert row["causalPath"]["heuristicValue"] is False
    assert v.rootCauseAddressed is True


def test_9_1_model_never_uncredits_a_heuristic_match(keyed, gitrepo, tmp_path):
    from audit_core.phases.p9_remediation.automated_remediation import verify_fixes

    repo, _ = gitrepo
    fix = _commit(repo, {"src/Vault.sol": VAULT_FIXED}, "F-1: reorder the debit")
    keyed(lambda n, q, s: 0.02)
    out = tmp_path / "out" / "p9_remediation"
    [v] = verify_fixes(repo, {"findings": [FINDING]}, output_dir=out)
    assert v.status == "fix-identified" and v.commitHash == fix
    assert v.rootCauseAddressed is True
    assert "matchedBy" not in v.jev


# ── 9.2 (#3761): classify the ambiguous PoC re-run ─────────────────────────

PANIC = ("Ran 1 test for test/Exploit.t.sol:Exploit\n"
         "[FAIL: panic: arithmetic underflow or overflow (0x11)] testExploit() (gas: 41234)\n"
         "Suite result: FAILED. 0 passed; 1 failed; 0 skipped\n")


@pytest.fixture
def poc_run(monkeypatch):
    from audit_core.phases.p9_remediation import automated_remediation as am

    def install(rc: int, stdout: str = "", stderr: str = ""):
        monkeypatch.setattr(am, "which", lambda b: "/usr/bin/" + b)
        monkeypatch.setattr(am, "run", lambda *a, **k: subprocess.CompletedProcess(
            a[0], rc, stdout, stderr))
    return install


POC = {"command": "forge test --match-test testExploit", "file": "test/Exploit.t.sol"}


def test_9_2_keyless_unchanged(keyless, poc_run, tmp_path):
    from audit_core.phases.p9_remediation.automated_remediation import (
        reexecute_poc,
        reexecute_poc_classified,
    )

    poc_run(1, PANIC)
    assert reexecute_poc(tmp_path, POC) == "exploit-neutralised"
    assert reexecute_poc_classified(tmp_path, POC, output_dir=tmp_path) == (
        "exploit-neutralised", {})
    poc_run(1, "Error: compilation failed\n")
    assert reexecute_poc(tmp_path, POC) == "not-runnable"


def test_9_2_panic_after_checked_arithmetic_is_neutralised_by_fix(keyed, poc_run, tmp_path):
    from audit_core.phases.p9_remediation.automated_remediation import reexecute_poc_classified

    fake = keyed(lambda n, q, s: "neutralised-by-fix")
    poc_run(1, PANIC + "stack backtrace:\n")  # a setup signature the heuristic trips on
    result, rec = reexecute_poc_classified(tmp_path, POC, finding=FINDING, output_dir=tmp_path)
    assert result == "exploit-neutralised"
    assert rec["label"] == "neutralised-by-fix"
    assert rec["heuristicValue"] == "not-runnable"
    assert "panic: arithmetic underflow" in fake.calls[0][0]["pocOutputTail"]
    _assert_resolves({"jev": rec}, tmp_path)


def test_9_2_model_never_manufactures_still_works(keyed, poc_run, tmp_path):
    from audit_core.phases.p9_remediation.automated_remediation import reexecute_poc_classified

    keyed(lambda n, q, s: "still-exploitable-different-assert")
    poc_run(1, PANIC)
    result, rec = reexecute_poc_classified(tmp_path, POC, finding=FINDING, output_dir=tmp_path)
    assert result == "not-runnable"
    assert rec["heuristicValue"] == "exploit-neutralised"


def test_9_2_unsure_answer_keeps_the_signature_match(keyed, poc_run, tmp_path):
    from audit_core.phases.p9_remediation.automated_remediation import reexecute_poc_classified

    keyed(lambda n, q, s: ("build/setup-error", 0.4))
    poc_run(1, PANIC)
    result, rec = reexecute_poc_classified(tmp_path, POC, finding=FINDING, output_dir=tmp_path)
    assert result == "exploit-neutralised"
    assert rec["label"] == "unknown"


@pytest.mark.parametrize("rc,expected", [(0, "exploit-still-works"), (124, "not-runnable")])
def test_9_2_rc_0_and_124_never_reach_the_model(keyed, poc_run, tmp_path, rc, expected):
    from audit_core.phases.p9_remediation.automated_remediation import reexecute_poc_classified

    fake = keyed(lambda n, q, s: "neutralised-by-fix")
    poc_run(rc, PANIC)
    assert reexecute_poc_classified(tmp_path, POC, finding=FINDING,
                                    output_dir=tmp_path) == (expected, {})
    assert fake.calls == []


# ── 9.3 (#3763): attribute a regression failure to the fix that caused it ──

FINDING_2 = {
    "id": "F-2", "title": "Zero-value deposit emits nothing", "severity": "Low",
    "rootCause": "deposit accepts msg.value == 0", "file": "src/Vault.sol", "line": 8,
}

SUITE_RED = ("Ran 2 tests for test/Vault.t.sol:VaultTest\n"
             "[PASS] testDeposit() (gas: 1000)\n"
             "[FAIL: assertion failed] testWithdraw() (gas: 2000)\n"
             "Suite result: FAILED. 1 passed; 1 failed; 0 skipped\n")


@pytest.fixture
def two_fixes(gitrepo):
    repo, _ = gitrepo
    first = _commit(repo, {"src/Vault.sol": VAULT_FIXED}, "F-1: reorder the debit")
    second = _commit(repo, {"src/Vault.sol": VAULT_FIXED.replace(
        "balances[msg.sender] += msg.value;",
        'require(msg.value > 0, "zero");\n        balances[msg.sender] += msg.value;')},
        "F-2: reject zero deposits")
    return repo, first, second


def test_9_3_keyless_fans_out_unchanged(keyless, two_fixes, monkeypatch, tmp_path):
    from audit_core.phases.p9_remediation import automated_remediation as am

    repo, _, _ = two_fixes
    monkeypatch.setattr(am, "_run_regression_suite", lambda r, skip_tools=False: "fail")
    out = tmp_path / "out" / "p9_remediation"
    fixes = am.verify_fixes(repo, {"findings": [FINDING, FINDING_2]}, output_dir=out,
                            skip_tools=True)
    assert [v.regressionResult for v in fixes] == ["fail", "fail"]
    assert all(v.jev == {} for v in fixes)


def test_9_3_failure_attaches_only_to_the_fix_it_exercises(keyed, two_fixes, monkeypatch,
                                                           tmp_path):
    from audit_core.phases.p9_remediation import automated_remediation as am

    repo, first, second = two_fixes
    monkeypatch.setattr(am, "_run_regression_suite_output",
                        lambda r, skip_tools=False: ("fail", SUITE_RED))

    def rule(name, q, state):
        if name.startswith("caused_"):
            return 0.9 if state.get("name") == "withdraw" else 0.1
        return None

    keyed(rule)
    out = tmp_path / "out" / "p9_remediation"
    f1, f2 = am.verify_fixes(repo, {"findings": [FINDING, FINDING_2]}, output_dir=out,
                             skip_tools=True)
    assert (f1.commitHash, f2.commitHash) == (first, second)
    # The suite-level result is measured and stays on both.
    assert f1.regressionResult == f2.regressionResult == "fail"
    assert set(f1.jev["regressionAttribution"]) == {"testWithdraw"}
    assert "regressionAttribution" not in f2.jev
    assert set(f2.jev["regressionNotAttributed"]) == {"testWithdraw"}
    _assert_resolves({"jev": f1.jev}, out)


def test_9_3_failing_test_names_are_parsed():
    from audit_core.phases.p9_remediation.automated_remediation import failing_tests

    assert failing_tests(SUITE_RED) == ["testWithdraw"]
    assert failing_tests("[FAIL. Reason: revert] testA() (gas: 1)\n"
                         "[FAIL: x] testB(uint256) (runs: 3)") == ["testA", "testB"]


# ── 9.4 (#3764): operational readiness from the code ───────────────────────

COMMENT_PAUSE = """pragma solidity ^0.8.20;
contract Treasury {
    address public owner;
    // TODO: add pause() before mainnet
    function withdraw(address to, uint256 amount) external {
        require(msg.sender == owner);
        payable(to).transfer(amount);
    }
}
"""

REAL_PAUSE = """pragma solidity ^0.8.20;
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
contract Pool is Pausable {
    function pause() external { _pause(); }
    function withdraw(uint256 amount) external whenNotPaused {
        payable(msg.sender).transfer(amount);
    }
}
"""


def _pause_rule(name, q, state):
    if name == "emergencyStop":
        bodies = " ".join(state.get("fundMovingFunctions", {}).values())
        return 0.9 if "whenNotPaused" in bodies else 0.08
    return None


def test_9_4_keyless_unchanged(keyless, tmp_path):
    from audit_core.phases.p9_remediation.automated_remediation import (
        assess_operational_readiness,
    )

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Treasury.sol").write_text(COMMENT_PAUSE)
    op = assess_operational_readiness(tmp_path, output_dir=tmp_path / "out")
    assert op.jev == {} and op.multisigDistribution == ""
    assert "Treasury.sol" in op.emergencyProcedures  # the text-presence result, as today


def test_9_4_comment_pause_is_not_an_emergency_stop(keyed, tmp_path):
    from audit_core.phases.p9_remediation.automated_remediation import (
        assess_operational_readiness,
    )

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Treasury.sol").write_text(COMMENT_PAUSE)
    (tmp_path / "src" / "Pool.sol").write_text(REAL_PAUSE)
    keyed(_pause_rule)
    out = tmp_path / "out" / "p9_remediation"
    op = assess_operational_readiness(tmp_path, output_dir=out)
    stop = op.jev["emergencyStop"]
    assert stop["Treasury"]["heuristicValue"] is True  # the comment trips the regex
    assert jev_p9.recorded_noul(stop["Treasury"]) == "no"
    assert jev_p9.recorded_noul(stop["Pool"]) == "yes"
    # The prose stays the scan's; the answers sit beside it.
    assert "Treasury.sol" in op.emergencyProcedures
    _assert_resolves({"jev": op.jev}, out)


def test_9_4_key_control_fills_blank_multisig_and_is_readable_by_p10(keyed, tmp_path):
    from audit_core.phases.p9_remediation.automated_remediation import (
        assess_operational_readiness,
    )

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Treasury.sol").write_text(COMMENT_PAUSE)
    keyed(lambda n, q, s: 0.1 if n == "keyControl" else None)
    op = assess_operational_readiness(tmp_path, output_dir=tmp_path / "out")
    assert "one key can act at once" in op.multisigDistribution
    assert "Treasury" in op.multisigDistribution
    rem = {"operationalReadiness": {"jev": op.jev}}
    assert jev_questions.readiness_record(rem, "Treasury", "keyControl") == \
        op.jev["keyControl"]["Treasury"]


# ── 9.5 (#3765): a bug class for each captured finding ─────────────────────

TWO_REENTRANCY = {"findings": [
    {"id": "F-1", "title": "Reentrancy in withdraw", "severity": "High",
     "rootCause": "external call before the balance is debited"},
    {"id": "F-7", "title": "Claim can be called twice in one transaction", "severity": "Medium",
     "rootCause": "external call before the claimed flag is set"},
    {"id": "F-9", "title": "Typo in event name", "severity": "Informational",
     "rootCause": "naming"},
]}


def test_9_5_taxonomy_is_the_documented_one():
    import re

    doc = (Path(__file__).resolve().parents[1] / "docs" / "bug-taxonomy.md").read_text()
    families = re.findall(r"^## \d+\. ", doc, re.MULTILINE)
    assert len(jev_p9.BUG_CLASSES) == len(families) + 1  # plus "other"
    assert "unknown" not in jev_p9.BUG_CLASSES


def test_9_5_keyless_unchanged(keyless):
    from audit_core.phases.p9_remediation.automated_remediation import capture_knowledge

    kc = capture_knowledge(TWO_REENTRANCY, {})
    assert kc.jev == {}
    assert kc.bugPatterns == ["[High] Reentrancy in withdraw",
                              "[Medium] Claim can be called twice in one transaction",
                              "[Informational] Typo in event name"]


def test_9_5_same_root_cause_pattern_gets_the_same_class(keyed, tmp_path):
    from audit_core.phases.p9_remediation.automated_remediation import capture_knowledge

    def rule(name, q, state):
        if "external call before" in state["finding"].get("rootCause", ""):
            return "reentrancy-composition"
        return ("business-logic-state", 0.4)

    keyed(rule)
    kc = capture_knowledge(TWO_REENTRANCY, {}, output_dir=tmp_path)
    classes = kc.jev["bugClass"]
    assert classes["F-1"]["bugClass"] == classes["F-7"]["bugClass"] == "reentrancy-composition"
    assert classes["F-9"]["bugClass"] == "unknown"  # low confidence is not the top option
    assert kc.bugPatterns[0] == "[High] Reentrancy in withdraw"  # the title is untouched
    _assert_resolves({"jev": kc.jev}, tmp_path)


# ── 9.6 (#3766): fix category and fix-vs-mitigation from the diff ──────────

#: The real fix reorders withdraw; an unrelated pause modifier lands on deposit.
VAULT_FIXED_WITH_PAUSE = VAULT_FIXED.replace(
    "function deposit() external payable {",
    "function deposit() external payable whenNotPaused {")


def _review(repo, commit, finding=FINDING, out=None, **kw):
    from audit_core.phases.p9_remediation.semi_automated_remediation import review_single_fix

    return review_single_fix(repo, {"findingId": finding["id"], "commitHash": commit,
                                    "status": "fix-identified"},
                             finding, kw.pop("triage", {}), output_dir=out, **kw)


def test_9_6_keyless_unchanged(keyless, gitrepo, tmp_path):
    repo, _ = gitrepo
    fix = _commit(repo, {"src/Vault.sol": VAULT_FIXED_WITH_PAUSE}, "F-1 fix")
    rv = _review(repo, fix, out=tmp_path / "out" / "p9_remediation")
    assert (rv.fixCategory, rv.classification) == ("guard-added", "mitigation")
    assert rv.jev == {}


def test_9_6_incidental_pause_is_not_a_compensating_control(keyed, gitrepo, tmp_path):
    repo, _ = gitrepo
    fix = _commit(repo, {"src/Vault.sol": VAULT_FIXED_WITH_PAUSE}, "F-1 fix")

    def rule(name, q, state):
        return {"fixCategory": "logic-rewrite", "fixKind": "root-cause-fix"}.get(name)

    keyed(rule)
    out = tmp_path / "out" / "p9_remediation"
    rv = _review(repo, fix, out=out)
    assert rv.fixCategory == "logic-rewrite"
    assert rv.classification == "fix"
    assert rv.jev["fixCategory"]["heuristicValue"] == "guard-added"
    assert rv.jev["fixKind"]["heuristicValue"] == "mitigation"
    _assert_resolves({"jev": rv.jev}, out)


def test_9_6_category_does_not_depend_on_regex_order(keyed, gitrepo, monkeypatch, tmp_path):
    from audit_core.phases.p9_remediation import semi_automated_remediation as semi

    repo, _ = gitrepo
    both = VAULT.replace("function withdraw(uint256 amount) external {",
                         "function withdraw(uint256 amount) external onlyOwner {\n"
                         "        require(amount > 0);")
    fix = _commit(repo, {"src/Vault.sol": both}, "F-1 fix")
    keyed(lambda n, q, s: {"fixCategory": "guard-added"}.get(n))
    first = _review(repo, fix, out=tmp_path / "a").fixCategory

    original = semi.classify_fix

    def swapped(diff_text):  # guard tested before access: the other rule order
        added = "\n".join(semi._added_lines(diff_text))
        return "guard-added" if semi._GUARD_RE.search(added) else original(diff_text)

    monkeypatch.setattr(semi, "classify_fix", swapped)
    jev_state.reset_memo()
    second = _review(repo, fix, out=tmp_path / "b").fixCategory
    assert first == second == "guard-added"


def test_9_6_unsure_answer_keeps_the_regex_category(keyed, gitrepo, tmp_path):
    repo, _ = gitrepo
    fix = _commit(repo, {"src/Vault.sol": VAULT_FIXED_WITH_PAUSE}, "F-1 fix")
    keyed(lambda n, q, s: {"fixCategory": ("logic-rewrite", 0.5),
                           "fixKind": ("mixed", 0.5)}.get(n))
    rv = _review(repo, fix, out=tmp_path / "out")
    assert (rv.fixCategory, rv.classification) == ("guard-added", "mitigation")
    assert rv.jev["fixCategory"]["label"] == "unknown"


# ── 9.7 (#3769): a suspicious fix by causal path, not by file identity ─────

BASE = """pragma solidity ^0.8.20;
abstract contract Base {
    mapping(address => uint256) public balances;
    function _debit(address who, uint256 amount) internal {
        balances[who] = balances[who] - amount;
    }
}
"""

CHILD = """pragma solidity ^0.8.20;
import {Base} from "./Base.sol";
contract Vault is Base {
    function withdraw(uint256 amount) external {
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        _debit(msg.sender, amount);
    }
}
"""

VAULT_TEST = """pragma solidity ^0.8.20;
contract VaultTest {
    function testReentrancyBlocked() public {
        // exercises the bug
    }
}
"""

CHILD_FINDING = {"id": "F-1", "title": "Reentrancy in withdraw", "severity": "High",
                 "rootCause": "withdraw sends before it debits", "file": "src/Vault.sol",
                 "line": 5}


@pytest.fixture
def inherit_repo(gitrepo):
    repo, _ = gitrepo
    _commit(repo, {"src/Base.sol": BASE, "src/Vault.sol": CHILD,
                   "test/Vault.t.sol": VAULT_TEST}, "split base")
    return repo


def _suspicious_rule(name, q, state):
    if name == "causalPath":
        return 0.9 if "Base" in state.get("inheritance", {}) else 0.1
    if name.startswith("deletedTest_"):
        return 0.9 if "testReentrancyBlocked" in json.dumps(state.get("deletedTests")) else 0.1
    return None


def test_9_7_keyless_flags_a_base_contract_fix(keyless, inherit_repo, tmp_path):
    fix = _commit(inherit_repo, {"src/Base.sol": BASE.replace(
        "internal {", "internal {\n        require(balances[who] >= amount);")}, "F-1 fix in base")
    rv = _review(inherit_repo, fix, finding=CHILD_FINDING, out=tmp_path / "out")
    assert rv.suspicious is True and rv.jev == {}


def test_9_7_base_contract_on_the_causal_path_is_not_suspicious(keyed, inherit_repo, tmp_path):
    fix = _commit(inherit_repo, {"src/Base.sol": BASE.replace(
        "internal {", "internal {\n        require(balances[who] >= amount);")}, "F-1 fix in base")
    fake = keyed(_suspicious_rule)
    out = tmp_path / "out" / "p9_remediation"
    rv = _review(inherit_repo, fix, finding=CHILD_FINDING, out=out)
    assert "Base" in fake.calls[0][0]["inheritance"]
    assert rv.suspicious is False and rv.suspiciousReasons == []
    assert rv.jev["suspicious"]["heuristicValue"] is True
    assert rv.jev["suspicious"]["causalPath"]["heuristicValue"] is False
    _assert_resolves({"jev": rv.jev}, out)


def test_9_7_deleting_the_only_test_of_the_bug_stays_suspicious(keyed, inherit_repo, tmp_path):
    from audit_core.phases.p9_remediation import semi_automated_remediation as semi

    fix = _commit(inherit_repo, {
        "src/Vault.sol": CHILD.replace("require(ok);\n        _debit(msg.sender, amount);",
                                       "_debit(msg.sender, amount);"),
        "test/Vault.t.sol": "pragma solidity ^0.8.20;\ncontract VaultTest {}\n"},
        "F-1 fix and drop the test")
    keyed(_suspicious_rule)
    rv = _review(inherit_repo, fix, finding=CHILD_FINDING, out=tmp_path / "out")
    assert rv.suspicious is True
    assert any(r.startswith(semi._DELETED_TEST_REASON) for r in rv.suspiciousReasons)
    assert jev_p9.recorded_noul(rv.jev["suspicious"]["deletedTests"]["test/Vault.t.sol"]) == "yes"


# ── 9.9 (#3809): storage layout from the compiler first, the model as fallback ──

VAULT_APPEND = VAULT.replace(
    "mapping(address => uint256) public balances;",
    "mapping(address => uint256) public balances;\n    uint256 public totalDeposits;")


def _layout(breaking: bool) -> dict:
    return {"status": "run", "breakingCount": int(breaking),
            "diffs": {"Vault": {"isBreaking": breaking, "breakingChanges": []}}}


def test_9_9_keyless_without_compiler_diff_unchanged(keyless, gitrepo, tmp_path):
    repo, _ = gitrepo
    fix = _commit(repo, {"src/Vault.sol": VAULT_APPEND}, "F-1 fix")
    rv = _review(repo, fix, out=tmp_path / "out", upgradeable=True)
    assert rv.newStorageVars and rv.storageLayoutSafe is False and rv.jev == {}


def test_9_9_compiler_safe_append_no_longer_blocks(keyless, gitrepo, tmp_path):
    repo, _ = gitrepo
    fix = _commit(repo, {"src/Vault.sol": VAULT_APPEND}, "F-1 fix")
    rv = _review(repo, fix, out=tmp_path / "out", upgradeable=True,
                 layout_diff=_layout(False))
    assert rv.storageLayoutSafe is True


def test_9_9_compiler_reorder_wins_over_any_model_answer(keyed, gitrepo, tmp_path):
    repo, _ = gitrepo
    fix = _commit(repo, {"src/Vault.sol": VAULT_APPEND}, "F-1 fix")
    fake = keyed(lambda n, q, s: "safe-append" if n == "storageLayout" else None)
    rv = _review(repo, fix, out=tmp_path / "out", upgradeable=True,
                 layout_diff=_layout(True))
    assert rv.storageLayoutSafe is False
    assert all("storageLayout" not in qs for _s, qs in fake.calls)
    assert "storageLayoutSafe" not in rv.jev


def test_9_9_model_fallback_when_the_compiler_diff_is_absent(keyed, gitrepo, tmp_path):
    repo, _ = gitrepo
    fix = _commit(repo, {"src/Vault.sol": VAULT_APPEND}, "F-1 fix")
    keyed(lambda n, q, s: "safe-append" if n == "storageLayout" else None)
    out = tmp_path / "out" / "p9_remediation"
    rv = _review(repo, fix, out=out, upgradeable=True,
                 layout_diff={"status": "skipped", "diffs": {}})
    assert rv.storageLayoutSafe is True
    assert rv.jev["storageLayoutSafe"]["heuristicValue"] is False
    _assert_resolves({"jev": rv.jev}, out)


# ── 9.8 (#3805): a reentrancy score for each new external call ─────────────

VAULT_TWO_CALLS = VAULT.replace("""    function deposit() external payable {""", """    modifier nonReentrant() { _; }

    function guardedOut(uint256 a) external nonReentrant {
        (bool ok, ) = payable(msg.sender).call{value: a}("");
        require(ok);
        balances[msg.sender] -= a;
    }

    function rawOut(uint256 a) external {
        (bool sent, ) = msg.sender.call{value: a}("");
        balances[msg.sender] -= a;
    }

    function deposit() external payable {""")


def _remediation_for(commit):
    return {"fixes": [{"findingId": "F-1", "commitHash": commit, "status": "fix-identified"}]}


def test_9_8_keyless_order_unchanged(keyless, gitrepo, tmp_path):
    from audit_core.phases.p9_remediation.semi_automated_remediation import (
        run_semi_automated_remediation,
    )

    repo, _ = gitrepo
    fix = _commit(repo, {"src/Vault.sol": VAULT_TWO_CALLS}, "F-1 fix")
    res = run_semi_automated_remediation(repo, _remediation_for(fix),
                                         findings={"findings": [FINDING]},
                                         output_dir=tmp_path / "out")
    notes = [n for n in res.regressionRiskNotes if "new external call" in n]
    assert "payable(msg.sender)" in notes[0] and "sent" in notes[1]
    assert "jev" not in json.dumps(res.to_dict())


def test_9_8_guarded_call_scores_lower_and_orders_the_notes(keyed, gitrepo, tmp_path):
    from audit_core.phases.p9_remediation.semi_automated_remediation import (
        run_semi_automated_remediation,
        scan_regression,
    )

    repo, _ = gitrepo
    fix = _commit(repo, {"src/Vault.sol": VAULT_TWO_CALLS}, "F-1 fix")

    def rule(name, q, state):
        if name.startswith("call_"):
            return 0.0 if "nonReentrant" in state["function"] else 4.0
        return None

    keyed(rule)
    out = tmp_path / "out" / "p9_remediation"
    res = run_semi_automated_remediation(repo, _remediation_for(fix),
                                         findings={"findings": [FINDING]},
                                         output_dir=out)
    [rv] = res.reviews
    diff = jev_p9.production_diff(jev_p9.commit_diff(repo, fix))
    assert rv.newExternalCalls == scan_regression(diff)[0]  # extraction unchanged
    scores = {row["call"]: row["answer"] for row in rv.jev["regressionRiskScore"]}
    assert set(scores) == set(rv.newExternalCalls)  # every extracted call is scored
    guarded = next(c for c in scores if "payable(msg.sender)" in c)
    raw = next(c for c in scores if "sent" in c)
    assert scores[guarded] < scores[raw]
    notes = [n for n in res.regressionRiskNotes if "new external call" in n]
    assert "sent" in notes[0] and "payable(msg.sender)" in notes[1]
    _assert_resolves({"jev": rv.jev}, out)


# ── 9.10 (#3811): an incomplete fix judged per site, by root cause ─────────

OTHER = """pragma solidity ^0.8.20;
contract Rewards {
    mapping(address => uint256) public owed;
    function claim() external {
        uint256 amt = owed[msg.sender];
        (bool ok, ) = msg.sender.call{value: amt}("");
        require(ok);
        owed[msg.sender] = 0;
    }
}
"""

VAULT_TWO_SITES = VAULT.replace("""    function deposit() external payable {""", """    function emergencyOut(uint256 amount) external {
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
        balances[msg.sender] -= amount;
    }

    function deposit() external payable {""")

REENTRANCY_FINDING = {**FINDING, "classification": "reentrancy"}


@pytest.fixture
def sites_repo(gitrepo):
    repo, _ = gitrepo
    _commit(repo, {"src/Vault.sol": VAULT_TWO_SITES, "src/Rewards.sol": OTHER}, "more code")
    fixed = VAULT_TWO_SITES.replace(
        """    function withdraw(uint256 amount) external {
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
        balances[msg.sender] -= amount;""",
        """    function withdraw(uint256 amount) external {
        balances[msg.sender] -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");""")
    fix = _commit(repo, {"src/Vault.sol": fixed}, "F-1 fix")
    src = (repo / "src" / "Vault.sol").read_text().splitlines()
    second = next(i for i, ln in enumerate(src, 1) if "function emergencyOut" in ln) + 1
    triage = {"findings": [
        {"id": "F-1", "classification": "reentrancy", "file": "src/Vault.sol:12"},
        {"id": "L-3", "classification": "reentrancy", "file": "src/Rewards.sol:6"},
        {"id": "L-4", "classification": "reentrancy", "file": f"src/Vault.sol:{second}"},
    ]}
    return repo, fix, triage, second


def _same_root(name, q, state):
    if name == "sameRootCause":
        return 0.9 if state["file"] == "src/Vault.sol" else 0.1
    return None


def test_9_10_keyless_unchanged(keyless, sites_repo, tmp_path):
    repo, fix, triage, _ = sites_repo
    rv = _review(repo, fix, finding=REENTRANCY_FINDING, out=tmp_path / "out", triage=triage)
    assert rv.incompleteFixLocations == ["src/Rewards.sol:6"]
    assert rv.incompleteFix is True and rv.jev == {}


def test_9_10_unrelated_lead_elsewhere_does_not_make_the_fix_partial(keyed, sites_repo,
                                                                    tmp_path):
    repo, fix, triage, second = sites_repo
    keyed(_same_root)
    out = tmp_path / "out" / "p9_remediation"
    rv = _review(repo, fix, finding=REENTRANCY_FINDING, out=out, triage=triage)
    assert "src/Rewards.sol:6" not in rv.incompleteFixLocations
    rec = rv.jev["incompleteFix"]["src/Rewards.sol:6"]
    assert rec["heuristicValue"] is True and jev_p9.recorded_noul(rec) == "no"
    # The second unfixed site of the same pattern in the same contract is seen.
    assert rv.incompleteFixLocations == [f"src/Vault.sol:{second}"]
    assert rv.incompleteFix is True
    assert "src/Vault.sol:12" not in rv.jev["incompleteFix"]  # the finding's own site
    _assert_resolves({"jev": rv.jev}, out)


# ── 9.11 (#3812): a real fix-induced hit reaches the status, a false one does not ──

VAULT_FIX_INDUCES = VAULT_FIXED.replace(
    """    function deposit() external payable {""",
    """    function sweep(address to) external {
        payable(to).call{value: address(this).balance}("");
    }

    function deposit() external payable {""")

FIXED_SUITE_GREEN = {"fixes": [{"findingId": "F-1", "status": "fix-identified",
                                "rootCauseAddressed": True, "regressionResult": "pass",
                                "pocResult": "exploit-neutralised"}]}


def _statuses(rv):
    from audit_core.models import RemediationReview
    from audit_core.phases.p9_remediation.manual_remediation import derive_statuses

    return derive_statuses(FIXED_SUITE_GREEN, RemediationReview(reviews=[rv]))


def test_9_11_keyless_any_induced_hit_blocks_fixed(keyless, gitrepo, tmp_path):
    repo, _ = gitrepo
    fix = _commit(repo, {"src/Vault.sol": VAULT_FIX_INDUCES}, "F-1 fix")
    rv = _review(repo, fix, out=tmp_path / "out")
    assert rv.fixInducedFindings and all(r.jev == {} for r in rv.fixInducedFindings)
    [st] = _statuses(rv)
    assert st.status == "partial" and st.jev == {}


def test_9_11_confirmed_unchecked_call_does_not_derive_fixed(keyed, gitrepo, tmp_path):
    repo, _ = gitrepo
    fix = _commit(repo, {"src/Vault.sol": VAULT_FIX_INDUCES}, "F-1 fix")
    keyed(lambda n, q, s: 0.9 if n == "realBug" else None)
    out = tmp_path / "out" / "p9_remediation"
    rv = _review(repo, fix, out=out)
    [st] = _statuses(rv)
    assert st.status == "partial" and st.verdict == "reject"
    assert "unchecked-external-call" in st.note
    assert st.jev["fixInducedBug"]
    _assert_resolves({"jev": st.jev}, out)


def test_9_11_hit_below_threshold_only_reaches_the_notes(keyed, gitrepo, tmp_path):
    from audit_core.phases.p9_remediation.semi_automated_remediation import (
        run_semi_automated_remediation,
    )

    repo, _ = gitrepo
    fix = _commit(repo, {"src/Vault.sol": VAULT_FIX_INDUCES}, "F-1 fix")
    keyed(lambda n, q, s: 0.1 if n == "realBug" else None)
    res = run_semi_automated_remediation(repo, _remediation_for(fix),
                                         findings={"findings": [FINDING]},
                                         output_dir=tmp_path / "out")
    [rv] = res.reviews
    assert any("fix-induced hazard 'unchecked-external-call'" in n
               for n in res.regressionRiskNotes)
    [st] = _statuses(rv)
    assert st.status == "fixed" and "fixInducedBug" not in st.jev


# ── 9.12 (#3813): the root-cause verdict pre-filled, and an input to the ladder ──


def _prepare(repo, fix, out):
    from audit_core.phases.p9_remediation.fix_verdict_proposals import (
        prepare_rootcause_verdict_tasks,
    )

    remediation = {"fixes": [{"findingId": "F-1", "commitHash": fix,
                              "status": "fix-identified", "rootCauseAddressed": True,
                              "pocResult": "exploit-neutralised"}]}
    return prepare_rootcause_verdict_tasks(remediation, {"findings": [FINDING]},
                                           repo=repo, output_dir=out)


def test_9_12_keyless_tasks_and_ladder_unchanged(keyless, gitrepo, tmp_path):
    from audit_core.models import RemediationReview
    from audit_core.phases.p9_remediation.manual_remediation import derive_statuses

    repo, _ = gitrepo
    fix = _commit(repo, {"src/Vault.sol": VAULT_FIXED}, "F-1 fix")
    tasks = _prepare(repo, fix, tmp_path / "p9_remediation")
    assert "jev" not in tasks["tasks"][0]
    # The agent's adverse verdict stays a note hint, as before.
    overlay = {"verdicts": [{"findingId": "F-1", "rootCauseVerdict": "symptom-only",
                             "rootCauseRationale": "second path"}]}
    [st] = derive_statuses(FIXED_SUITE_GREEN, RemediationReview(), rootcause_verdicts=overlay)
    assert st.status == "fixed" and "symptom-only" in st.note and st.jev == {}


def test_9_12_symptom_only_does_not_derive_fixed(keyed, gitrepo, tmp_path):
    from audit_core.models import RemediationReview
    from audit_core.phases.p9_remediation.fix_verdict_proposals import rootcause_prefill
    from audit_core.phases.p9_remediation.manual_remediation import derive_statuses

    repo, _ = gitrepo
    fix = _commit(repo, {"src/Vault.sol": VAULT_FIXED}, "F-1 fix")
    keyed(lambda n, q, s: "symptom-only" if n == "rootCauseVerdict" else None)
    out = tmp_path / "out" / "p9_remediation"
    tasks = _prepare(repo, fix, out)
    rec = tasks["tasks"][0]["jev"]["rootCauseVerdict"]
    assert rec["label"] == "symptom-only"
    assert rec["rootCauseRationale"].startswith("typed-model distribution: symptom-only")
    prefill = rootcause_prefill(tasks)
    # The PoC is neutralised and the suite passes, and still not `fixed`.
    [st] = derive_statuses(FIXED_SUITE_GREEN, RemediationReview(), rootcause_prefill=prefill)
    assert st.status == "partial" and st.verdict == "reject"
    assert st.jev["rootCauseVerdict"]["source"] == "model"
    _assert_resolves({"jev": st.jev}, out)


def test_9_12_agent_verdict_is_never_overwritten_and_wins(keyed, gitrepo, tmp_path):
    from audit_core.models import RemediationReview
    from audit_core.phases.p9_remediation.fix_verdict_proposals import (
        apply_rootcause_verdicts,
        rootcause_prefill,
    )
    from audit_core.phases.p9_remediation.manual_remediation import derive_statuses

    repo, _ = gitrepo
    fix = _commit(repo, {"src/Vault.sol": VAULT_FIXED}, "F-1 fix")
    out = tmp_path / "out" / "p9_remediation"
    overlay = apply_rootcause_verdicts(
        [{"findingId": "F-1", "rootCauseVerdict": "fixed-root-cause",
          "rootCauseRationale": "the debit moved above the call"}], output_dir=out)
    before = (out / "rootcause-verdicts.json").read_bytes()
    keyed(lambda n, q, s: "symptom-only" if n == "rootCauseVerdict" else None)
    tasks = _prepare(repo, fix, out)
    assert (out / "rootcause-verdicts.json").read_bytes() == before
    [st] = derive_statuses(FIXED_SUITE_GREEN, RemediationReview(), rootcause_verdicts=overlay,
                           rootcause_prefill=rootcause_prefill(tasks))
    assert st.status == "fixed"
    assert st.jev["rootCauseVerdict"]["source"] == "agent"


def test_9_12_finalize_reads_the_prefill_from_the_tasks_file(keyed, gitrepo, tmp_path):
    from audit_core.phases.p9_remediation.manual_remediation import run_manual_remediation

    repo, _ = gitrepo
    fix = _commit(repo, {"src/Vault.sol": VAULT_FIXED}, "F-1 fix")
    keyed(lambda n, q, s: "new-issue" if n == "rootCauseVerdict" else None)
    out = tmp_path / "out" / "p9_remediation"
    _prepare(repo, fix, out)
    rem = run_manual_remediation(repo, FIXED_SUITE_GREEN, {}, output_dir=out)
    assert [s.status for s in rem.statuses] == ["partial"]


# ── 9.13 (#3816): confirm each autofix match is the bug before rewriting ───

AUTH = """pragma solidity ^0.8.20;
contract Auth {
    address owner;
    // never authorise with tx.origin in this contract
    function f() external {
        require(tx.origin == owner);
    }
}
"""

AUTH_REPORT = {"findings": [{"id": "F-3", "title": "Phishable tx.origin authorization",
                             "file": "src/Auth.sol", "rootCause": "f authorises tx.origin"}]}


def _comment_rule(name, q, state):
    target = next(ln for ln in state["snippet"].split("\n")
                  if ln.startswith(f"{state['line']}: "))
    return 0.05 if "//" in target else 0.95


def test_9_13_keyless_rewrites_every_match(keyless):
    from audit_core.phases.p9_remediation.autofix_patch import run_autofix_patch

    res = run_autofix_patch(AUTH_REPORT, [("src/Auth.sol", AUTH)], skip_tools=True)
    [patch] = res.patches
    # The comment AND the code are rewritten.
    assert "+    // never authorise with msg.sender" in patch.diff
    assert "+        require(msg.sender == owner);" in patch.diff
    assert res.jev == {} and patch.jev == {}


def test_9_13_comment_match_is_not_rewritten(keyed, tmp_path):
    from audit_core.phases.p9_remediation.autofix_patch import (
        build_autofix_patch,
        run_autofix_patch,
    )

    keyed(_comment_rule)
    res = run_autofix_patch(AUTH_REPORT, [("src/Auth.sol", AUTH)], skip_tools=True,
                            decisions_dir=tmp_path)
    [patch] = res.patches
    assert "+        require(msg.sender == owner);" in patch.diff
    assert "never authorise with msg.sender" not in patch.diff
    sites = {s["line"]: s for s in patch.jev["sites"]}
    assert sites[4]["rewritten"] is False and sites[6]["rewritten"] is True
    _assert_resolves(res.to_dict(), tmp_path)

    # The patch text for a confirmed site is the rule's own rewrite, byte for byte.
    only_code = [("src/Auth.sol", AUTH.replace("    // never authorise with tx.origin in this "
                                               "contract\n", "    //\n"))]
    plain = build_autofix_patch(AUTH_REPORT, only_code, skip_tools=True)
    confirmed = build_autofix_patch(AUTH_REPORT, only_code, skip_tools=True,
                                    site_verdicts={("src/Auth.sol", "tx-origin-to-msg-sender",
                                                    6): {"probability": 0.95}})
    assert confirmed.patches[0].diff == plain.patches[0].diff


def test_9_13_every_site_rejected_leaves_no_patch_and_says_why(keyed, tmp_path):
    from audit_core.phases.p9_remediation.autofix_patch import run_autofix_patch

    keyed(lambda n, q, s: 0.05)
    res = run_autofix_patch(AUTH_REPORT, [("src/Auth.sol", AUTH)], skip_tools=True,
                            decisions_dir=tmp_path)
    assert res.patches == []
    reason = next(u.reason for u in res.unmatchedRules if u.id == "tx-origin-to-msg-sender")
    assert "judged no match to be the bug" in reason
    assert len(res.jev["sites"]) == 2


# ── 9.14 (#3819): guard-closes-finding in the join, and a priority Score ───


def _cut_and_findings():
    from audit_core.phases.p2_threat_modeling.mitigation_cutset import build_cut_set
    from tests.test_p2_optimizers import _scenarios, _scn

    paths = _scenarios(
        _scn("SCN-001", ["reentrant settleAuction callback"], "high"),
        _scn("SCN-002", ["Storage slot collision after upgrade (shifted layout)"]),
    )
    findings = {"findings": [
        {"id": "H-01", "title": "settleAuction is reentrant", "severity": "High",
         "description": "the callback re-enters settleAuction"},
        # Shares no significant word with the storage guard, and is closed by it.
        {"id": "H-03", "title": "Proxy admin overwritten by implementation variable",
         "severity": "Critical", "description": "implementation declares owner first"},
    ]}
    return build_cut_set(paths).to_dict(), findings


def _guard_rule(name, q, state):
    fid = state.get("finding", {}).get("id")
    text = q.get("instructions", "")
    if name.startswith("closes:"):
        if "settleAuction" in text:
            return 0.1  # shares two tokens with H-01, and the model says no
        if "Storage slot" in text and fid == "H-03":
            return 0.9  # shares no token with H-03, and the model says yes
        return 0.1
    if name == "priority":
        return 4.0 if any(f.get("severity") == "Critical" for f in state["findings"]) else 1.0
    return None


def test_9_14_keyless_unchanged(keyless, tmp_path):
    from audit_core.phases.p2_threat_modeling.mitigation_cutset import remediation_priority

    cut, findings = _cut_and_findings()
    plain = remediation_priority(cut, findings=findings)
    assert plain == remediation_priority(cut, findings=findings, repo=tmp_path,
                                         output_dir=tmp_path / "p9_remediation")
    assert "jev" not in json.dumps(plain)


def test_9_14_model_answer_decides_the_join_not_the_token_overlap(keyed, tmp_path, reference_logos):
    from audit_core.phases.p2_threat_modeling.mitigation_cutset import remediation_priority

    cut, findings = _cut_and_findings()
    plain, _ = remediation_priority(cut, findings=findings)
    assert [r["findingIds"] for r in plain if r.get("source") == "cut-set"] == [["H-01"]]
    keyed(_guard_rule)
    out = tmp_path / "audit-output" / "p9_remediation"
    order, notes = remediation_priority(cut, findings=findings, repo=tmp_path, output_dir=out)
    cut_rows = [r for r in order if r.get("source") == "cut-set"]
    [row] = cut_rows
    assert "Storage slot" in row["guard"] and row["findingIds"] == ["H-03"]
    assert row["joinConfidence"] == "typed-model"
    assert row["jev"]["joins"]["H-03"]["heuristicValue"] is False
    assert "close none of this audit's findings" in notes  # the reentrancy guard
    _assert_resolves({"rows": order}, out)


def test_9_14_every_entry_is_scored_and_ordered_by_the_score(keyed, tmp_path):
    from audit_core.phases.p2_threat_modeling.mitigation_cutset import remediation_priority

    # No cut set: the findings fallback order is severity-first; the score reorders it.
    findings = {"findings": [
        {"id": "M-01", "title": "fee rounding", "severity": "Medium", "rootCause": "rounding"},
        {"id": "L-01", "title": "missing event", "severity": "Low", "rootCause": "events"},
    ]}
    keyed(lambda n, q, s: (3.0 if s["findings"][0]["id"] == "L-01" else 1.0)
          if n == "priority" else None)
    order, notes = remediation_priority(None, findings=findings, repo=tmp_path,
                                        output_dir=tmp_path / "p9_remediation")
    assert all("priority" in r["jev"] for r in order)
    assert [r["findingIds"] for r in order] == [["L-01"], ["M-01"]]
    assert [r["rank"] for r in order] == [1, 2]
    assert order[0]["jev"]["priority"]["heuristicValue"] == 2  # its severity-first rank
    scores = [r["jev"]["priority"]["answer"] for r in order]
    assert scores == sorted(scores, reverse=True)
    assert "fix-priority score" in notes
