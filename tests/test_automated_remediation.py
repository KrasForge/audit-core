"""Lock-in tests for Phase 9A ``_check_bytecode_match`` (#1217) and for the
fix-identification evidence gate (#1221).

The #1217 tests guard the regression where the deployment bytecode check
returned ``True`` for *any* deployed contract with non-empty on-chain code,
without ever comparing the on-chain bytecode against the audited build
artefacts.

The #1221 tests guard the regression where ``verify_fixes`` marked a finding
``fix-identified`` + ``rootCauseAddressed`` from a commit-message mention plus a
filename substring — so a comment- or whitespace-only edit that merely named the
finding id read as a fix.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from audit_core.phases.p9_remediation.automated_remediation import (
    _check_bytecode_match,
    _load_prior_review,
    run_automated_remediation,
    verify_deployment,
    verify_fixes,
)

MODULE = "audit_core.phases.p9_remediation.automated_remediation.run"
WHICH = "audit_core.phases.p9_remediation.automated_remediation.which"


def _write_artifact(repo: Path, name: str, deployed_hex: str) -> None:
    """Write a Foundry-style build artefact under ``out/<name>.sol/``."""
    art = repo / "out" / f"{name}.sol" / f"{name}.json"
    art.parent.mkdir(parents=True, exist_ok=True)
    art.write_text(json.dumps({"deployedBytecode": {"object": deployed_hex}}))


def _cast_returning(code: str):
    """Fake ``run`` that emulates ``cast code`` returning *code*."""

    def _run(*_args, **_kwargs):
        return SimpleNamespace(returncode=0, stdout=code, stderr="")

    return _run


def test_matching_bytecode_returns_true(tmp_path: Path) -> None:
    """On-chain code equal to the artefact's deployed bytecode → True."""
    code = "0x60806040526004361061003f"
    _write_artifact(tmp_path, "Vault", code)
    info = {"rpcUrl": "http://rpc", "addresses": {"Vault": "0xabc"}}
    with patch(MODULE, _cast_returning(code)):
        assert _check_bytecode_match(tmp_path, info["addresses"], info) is True


def test_matching_bytecode_ignores_metadata(tmp_path: Path) -> None:
    """Same code with a differing CBOR metadata trailer still matches."""
    core = "60806040526004361061003f"
    # trailer = <metadata bytes> + <2-byte length>; length 0x0003 = 3 bytes.
    artefact_code = "0x" + core + "aabbcc" + "0003"
    on_chain_code = "0x" + core + "ddeeff" + "0003"
    _write_artifact(tmp_path, "Vault", artefact_code)
    info = {"rpcUrl": "http://rpc", "addresses": {"Vault": "0xabc"}}
    with patch(MODULE, _cast_returning(on_chain_code)):
        assert _check_bytecode_match(tmp_path, info["addresses"], info) is True


def test_differing_bytecode_returns_false(tmp_path: Path) -> None:
    """On-chain code differing from the artefact → False (mismatch)."""
    _write_artifact(tmp_path, "Vault", "0x60806040526004361061003f")
    info = {"rpcUrl": "http://rpc", "addresses": {"Vault": "0xabc"}}
    with patch(MODULE, _cast_returning("0xdeadbeefdeadbeefdeadbeef")):
        assert _check_bytecode_match(tmp_path, info["addresses"], info) is False


def test_nonempty_but_unverified_is_not_a_match(tmp_path: Path) -> None:
    """Deployed code present but NO local baseline → unverified, not True.

    This is the exact #1217 false positive: previously any non-empty on-chain
    code returned True. With no artefact/expectedBytecode for the label the
    check must not claim a match. It now returns None (NOT CHECKED) rather than
    False, because False is the same answer a genuine mismatch gets (#3720);
    the #1217 property — never True without a comparison — is unchanged.
    """
    info = {"rpcUrl": "http://rpc", "addresses": {"Unknown": "0xabc"}}
    with patch(MODULE, _cast_returning("0x60806040deadbeef")):
        assert _check_bytecode_match(tmp_path, info["addresses"], info) is None


def test_explicit_expected_bytecode_mismatch(tmp_path: Path) -> None:
    """An explicit expectedBytecode baseline is honoured and compared."""
    info = {
        "rpcUrl": "http://rpc",
        "addresses": {"Vault": "0xabc"},
        "expectedBytecode": {"Vault": "0x60806040aaaa"},
    }
    with patch(MODULE, _cast_returning("0x60806040bbbb")):
        assert _check_bytecode_match(tmp_path, info["addresses"], info) is False


def test_no_rpc_returns_not_checked(tmp_path: Path) -> None:
    """Without an RPC URL the check cannot run → None (NOT CHECKED). (#3720)"""
    _write_artifact(tmp_path, "Vault", "0x60806040")
    info = {"addresses": {"Vault": "0xabc"}}
    assert _check_bytecode_match(tmp_path, info["addresses"], info) is None


def test_cast_error_returns_not_checked(tmp_path: Path) -> None:
    """A ``cast`` failure is NOT CHECKED, not a mismatch and not a match.

    It must never be True (#1217), and it must not be False either: False is
    what a deployment of the wrong bytecode returns, and a broken RPC is not
    evidence of that. (#3720)
    """
    _write_artifact(tmp_path, "Vault", "0x60806040")
    info = {"rpcUrl": "http://rpc", "addresses": {"Vault": "0xabc"}}

    def _fail(*_args, **_kwargs):
        return SimpleNamespace(returncode=1, stdout="", stderr="boom")

    with patch(MODULE, _fail):
        assert _check_bytecode_match(tmp_path, info["addresses"], info) is None


# ── #1221 — fix-identification requires real code-change evidence ──────────

# A small contract whose withdraw() require() sits on line 8 (1-based). The
# tests below make different kinds of commit against this locus and assert what
# counts as a fix.
_VAULT_SOL = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Vault {
    mapping(address => uint256) public balance;

    function withdraw(uint256 amount) external {
        require(amount <= balance[msg.sender], "insufficient");
        balance[msg.sender] -= amount;
        payable(msg.sender).transfer(amount);
    }
}
"""

_FINDING_LINE = 8  # the require() in withdraw()


def _git(repo: Path, *args: str) -> None:
    """Run a git command in *repo* with a throwaway committer identity."""
    subprocess.run(
        ["git", "-c", "user.email=t@example.com", "-c", "user.name=t", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )


def _init_repo(repo: Path) -> Path:
    """Initialise a git repo containing ``src/Vault.sol`` with one commit."""
    (repo / "src").mkdir(parents=True, exist_ok=True)
    sol = repo / "src" / "Vault.sol"
    sol.write_text(_VAULT_SOL)
    _git(repo, "init")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial import")
    return sol


def _findings(line: int = _FINDING_LINE) -> dict:
    return {"findings": [{"id": "F-1", "file": "src/Vault.sol", "line": line}]}


def test_comment_only_mention_is_not_fix_identified(tmp_path: Path) -> None:
    """A commit that names the finding but only adds a comment is not a fix."""
    sol = _init_repo(tmp_path)
    lines = sol.read_text().splitlines()
    lines[5] = "    // F-1: reviewed withdraw, no change"  # was a blank line
    sol.write_text("\n".join(lines) + "\n")
    _git(tmp_path, "commit", "-am", "address F-1: annotate withdraw")

    result = verify_fixes(tmp_path, _findings(), skip_tools=True)
    assert len(result) == 1
    v = result[0]
    assert v.status == "fix-referenced"
    assert v.rootCauseAddressed is False


def test_whitespace_only_edit_is_not_fix_identified(tmp_path: Path) -> None:
    """A commit that names the finding but only re-indents code is not a fix."""
    sol = _init_repo(tmp_path)
    lines = sol.read_text().splitlines()
    # Same require() text, extra leading whitespace — behaviour is unchanged.
    lines[_FINDING_LINE - 1] = (
        '                require(amount <= balance[msg.sender], "insufficient");'
    )
    sol.write_text("\n".join(lines) + "\n")
    _git(tmp_path, "commit", "-am", "style F-1: reindent withdraw")

    v = verify_fixes(tmp_path, _findings(), skip_tools=True)[0]
    assert v.status == "fix-referenced"
    assert v.rootCauseAddressed is False


def test_real_code_change_at_locus_is_fix_identified(tmp_path: Path) -> None:
    """A substantive code change at the finding's line → fix + root cause."""
    sol = _init_repo(tmp_path)
    lines = sol.read_text().splitlines()
    lines[_FINDING_LINE - 1] = (
        '        require(amount > 0 && amount <= balance[msg.sender], "bad");'
    )
    sol.write_text("\n".join(lines) + "\n")
    _git(tmp_path, "commit", "-am", "fix F-1: guard withdraw amount")

    v = verify_fixes(tmp_path, _findings(), skip_tools=True)[0]
    assert v.status == "fix-identified"
    assert v.rootCauseAddressed is True


def test_change_away_from_locus_is_not_root_cause(tmp_path: Path) -> None:
    """A real change to the file but far from the finding line → not root cause.

    Still ``fix-identified`` (a substantive change to the file exists), but
    ``rootCauseAddressed`` stays False so downstream 9C treats it as partial
    rather than fixed.
    """
    sol = _init_repo(tmp_path)
    lines = sol.read_text().splitlines()
    lines[_FINDING_LINE - 1] = (
        '        require(amount > 0 && amount <= balance[msg.sender], "bad");'
    )
    sol.write_text("\n".join(lines) + "\n")
    _git(tmp_path, "commit", "-am", "fix F-1 near top of file")

    # Finding claims a locus far from the changed line 8.
    v = verify_fixes(tmp_path, _findings(line=400), skip_tools=True)[0]
    assert v.status == "fix-identified"
    assert v.rootCauseAddressed is False


def test_no_referencing_commit_is_no_fix_found(tmp_path: Path) -> None:
    """A substantive change whose message never names the finding is no fix."""
    sol = _init_repo(tmp_path)
    lines = sol.read_text().splitlines()
    lines[_FINDING_LINE - 1] = (
        '        require(amount > 0 && amount <= balance[msg.sender], "bad");'
    )
    sol.write_text("\n".join(lines) + "\n")
    _git(tmp_path, "commit", "-am", "refactor withdraw guard")

    v = verify_fixes(tmp_path, _findings(), skip_tools=True)[0]
    assert v.status == "no-fix-found"
    assert v.rootCauseAddressed is False


# ── #1223 — deployment flags must not echo operator input as verified ──────

# ``verify_deployment`` used to copy proxyWiring/initializerCalled/
# parametersCorrect verbatim from the operator-supplied ``deployment_info`` into
# the verified-result fields, so a config asserting ``initializerCalled: true``
# read as an on-chain-checked green result and the classic uninitialized-proxy
# risk went undetected. The verified fields must now reflect only independent
# evidence; unverified operator claims are recorded under ``operatorAsserted``.


def test_operator_flags_not_promoted_to_verified_fields(tmp_path: Path) -> None:
    """Operator flags alone (no on-chain evidence) do not populate verified fields."""
    info = {
        "proxyWiring": "UUPS",
        "initializerCalled": True,
        "parametersCorrect": True,
    }
    dv = verify_deployment(tmp_path, info, skip_tools=True)

    # None of the verified-result fields may be promoted on operator input
    # alone. They read None (NOT CHECKED) rather than False, since nothing was
    # measured; #1223's property — never True on the operator's say-so — is
    # what this test is for and it is unchanged. (#3720)
    assert dv.initializerCalled is None
    assert dv.parametersCorrect is None
    assert dv.proxyWiring == ""


def test_operator_flags_quarantined_under_operator_asserted(tmp_path: Path) -> None:
    """Unverified operator claims survive, quarantined under ``operatorAsserted``."""
    info = {
        "proxyWiring": "UUPS",
        "initializerCalled": True,
        "parametersCorrect": True,
    }
    dv = verify_deployment(tmp_path, info, skip_tools=True)

    assert dv.operatorAsserted == {
        "proxyWiring": "UUPS",
        "initializerCalled": True,
        "parametersCorrect": True,
    }


def test_onchain_initializer_evidence_yields_verified(tmp_path: Path) -> None:
    """A genuine on-chain ``initialized()(bool)`` → true promotes to verified.

    Confirms the evidence path still yields a positive: with an RPC + proxy
    address and ``cast call`` reporting ``true``, initializerCalled becomes a
    verified ``True`` and is no longer merely operator-asserted.
    """
    info = {
        "rpcUrl": "http://rpc",
        "proxyAddress": "0xabc",
        "initializerCalled": True,
    }
    with patch(MODULE, _cast_returning("true")), \
            patch(WHICH, lambda _tool: "/usr/bin/cast"):
        dv = verify_deployment(tmp_path, info, skip_tools=False)

    assert dv.initializerCalled is True
    assert "initializerCalled" not in dv.operatorAsserted


def test_onchain_initializer_false_stays_unverified(tmp_path: Path) -> None:
    """An on-chain read of ``false`` does not verify; the claim stays asserted."""
    info = {
        "rpcUrl": "http://rpc",
        "proxyAddress": "0xabc",
        "initializerCalled": True,
    }
    with patch(MODULE, _cast_returning("false")), \
            patch(WHICH, lambda _tool: "/usr/bin/cast"):
        dv = verify_deployment(tmp_path, info, skip_tools=False)

    assert dv.initializerCalled is False
    assert dv.operatorAsserted.get("initializerCalled") is True


# ── #3720 — an unchecked deployment is NOT CHECKED, not four failed checks ──
#
# `DeploymentVerification`'s four result fields were plain bools defaulting to
# False, so a target with no deployment at all (a pre-deployment contest
# snapshot) produced an all-False block that `_render_remediation` printed as
# "Bytecode Match: No / Commit Match: No / Initializer Called: No / Parameters
# Correct: No". A client reads that as "the deployment WAS checked and failed
# every check": wrong bytecode, wrong commit, an uninitialized proxy. Nothing
# was checked. Same shape as #3542/#3681 in the block next door, and the same
# answer: the unmeasured state gets its own value.


def test_no_deployment_reports_not_applicable_not_four_failures(
    tmp_path: Path,
) -> None:
    """No deployment described → every field None and status notApplicable."""
    dv = verify_deployment(tmp_path, {}, skip_tools=True)

    assert dv.bytecodeMatch is None
    assert dv.commitMatch is None
    assert dv.initializerCalled is None
    assert dv.parametersCorrect is None
    assert dv.status == "notApplicable"
    # The reason has to say there was nothing to check, because that sentence is
    # what the renderer prints in place of the four fabricated "No"s.
    assert "no deployment was described" in dv.reason


def test_unchecked_deployment_renders_as_not_checked(tmp_path: Path) -> None:
    """The tri-state must survive into remediation.md, which is what is read."""
    from audit_core.render import _render_remediation

    dv = verify_deployment(tmp_path, {}, skip_tools=True)
    md = _render_remediation({"deployment": dv.__dict__})

    assert "**Bytecode Match:** not checked" in md
    assert "**Commit Match:** not checked" in md
    assert "**Initializer Called:** not checked" in md
    assert "**Parameters Correct:** not checked" in md
    assert "**NOT CHECKED** (notApplicable)" in md
    # No fabricated failure anywhere in the section.
    assert ":** No" not in md


def test_measured_mismatch_still_renders_loudly(tmp_path: Path) -> None:
    """A real measured negative keeps rendering "No", exactly as before.

    The fix must not silence a genuine adverse result: this is the case where
    the deployed commit is not the audited commit, and it has to stay loud.
    """
    from audit_core.render import _render_remediation

    (tmp_path / ".git").mkdir()
    info = {"commitHash": "abc123"}
    with patch(MODULE, lambda *_a, **_k: SimpleNamespace(
            returncode=0, stdout="fff000", stderr="")):
        dv = verify_deployment(tmp_path, info, skip_tools=True)

    assert dv.commitMatch is False
    assert dv.status == "run"
    md = _render_remediation({"deployment": dv.__dict__})
    assert "**Commit Match:** No" in md
    # ...while the checks that never ran stay distinguishable from it.
    assert "**Bytecode Match:** not checked" in md


# ── #1764 — 9A must read the real 9B review from remediation-review.json ────
#
# In the canonical remediation_check → remediation_review → remediation_finalize
# flow, 9B writes its per-fix storage-layout verdict only to the standalone
# ``remediation-review.json``; the embedded ``review`` block the 9A caller passes
# as ``prior_review`` stays empty until 9C. Without reading the standalone file
# ``fixes[].storageLayoutSafe`` stayed unassessed even for a fix 9B
# flagged unsafe. ``run_automated_remediation`` must resolve the on-disk review
# (via ``_load_prior_review``) so the verdict lands on ``fixes[]`` in one pass.


def _one_finding() -> dict:
    """A single finding whose id the review below flags unsafe."""
    return {"findings": [{"id": "F-1", "file": "src/Vault.sol", "line": 8}]}


def _write_review(output_dir: Path, text: str) -> None:
    """Write raw *text* to ``remediation-review.json`` under *output_dir*."""
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "remediation-review.json").write_text(text)


def _fix_for(rem, finding_id: str):
    """Return the FixVerification for *finding_id* from a Remediation result."""
    return next(f for f in rem.fixes if f.findingId == finding_id)


def test_disk_review_flags_fix_unsafe_after_run(tmp_path: Path) -> None:
    """A remediation-review.json flagging a fix unsafe lands on fixes[] after 9A."""
    output_dir = tmp_path / "p9_remediation"
    _write_review(
        output_dir,
        json.dumps({"reviews": [{"findingId": "F-1", "storageLayoutSafe": False}]}),
    )

    rem = run_automated_remediation(
        tmp_path, _one_finding(), output_dir=output_dir, skip_tools=True,
    )

    assert _fix_for(rem, "F-1").storageLayoutSafe is False


def test_no_review_file_leaves_the_verdict_unassessed(tmp_path: Path) -> None:
    """With no remediation-review.json on disk the verdict is NOT ASSESSED.

    It used to be `True`, which is #3542's defect in the optimistic direction:
    on a run with no fix branch at all, 29 findings reported the upgrade
    layout-safe while the 9B review reported `null` for the same 29. (#3681)
    """
    output_dir = tmp_path / "p9_remediation"
    output_dir.mkdir()

    rem = run_automated_remediation(
        tmp_path, _one_finding(), output_dir=output_dir, skip_tools=True,
    )

    assert _fix_for(rem, "F-1").storageLayoutSafe is None


def test_empty_review_file_leaves_the_verdict_unassessed(tmp_path: Path) -> None:
    """An empty ``reviews`` list assessed nothing, so the verdict stays None."""
    output_dir = tmp_path / "p9_remediation"
    _write_review(output_dir, json.dumps({"reviews": []}))

    rem = run_automated_remediation(
        tmp_path, _one_finding(), output_dir=output_dir, skip_tools=True,
    )

    assert _fix_for(rem, "F-1").storageLayoutSafe is None


def test_corrupt_review_file_leaves_it_unassessed_no_crash(tmp_path: Path) -> None:
    """A corrupt remediation-review.json degrades to NOT ASSESSED, no crash."""
    output_dir = tmp_path / "p9_remediation"
    _write_review(output_dir, "{ this is not valid json")

    rem = run_automated_remediation(
        tmp_path, _one_finding(), output_dir=output_dir, skip_tools=True,
    )

    assert _fix_for(rem, "F-1").storageLayoutSafe is None


def test_embedded_prior_review_used_when_no_disk_file(tmp_path: Path) -> None:
    """With no disk file, an explicit ``prior_review`` fallback still applies."""
    output_dir = tmp_path / "p9_remediation"
    output_dir.mkdir()
    prior = {"reviews": [{"findingId": "F-1", "storageLayoutSafe": False}]}

    rem = run_automated_remediation(
        tmp_path, _one_finding(),
        output_dir=output_dir, prior_review=prior, skip_tools=True,
    )

    assert _fix_for(rem, "F-1").storageLayoutSafe is False


def test_disk_review_overrides_embedded_prior_review(tmp_path: Path) -> None:
    """The on-disk 9B review is preferred over the (empty) embedded review."""
    output_dir = tmp_path / "p9_remediation"
    _write_review(
        output_dir,
        json.dumps({"reviews": [{"findingId": "F-1", "storageLayoutSafe": False}]}),
    )
    # The empty embedded review the 9A caller passes in the canonical flow.
    rem = run_automated_remediation(
        tmp_path, _one_finding(),
        output_dir=output_dir, prior_review={"reviews": []}, skip_tools=True,
    )

    assert _fix_for(rem, "F-1").storageLayoutSafe is False


# ── #1764 — _load_prior_review helper resolution ───────────────────────────


def test_load_prior_review_prefers_disk_when_reviews_truthy(tmp_path: Path) -> None:
    """A remediation-review.json with truthy ``reviews`` is returned over fallback."""
    _write_review(
        tmp_path,
        json.dumps({"reviews": [{"findingId": "F-1", "storageLayoutSafe": False}]}),
    )
    loaded = _load_prior_review(tmp_path, {"reviews": []})
    assert loaded == {"reviews": [{"findingId": "F-1", "storageLayoutSafe": False}]}


def test_load_prior_review_falls_back_when_file_missing(tmp_path: Path) -> None:
    """A missing remediation-review.json degrades to the passed fallback."""
    fallback = {"reviews": [{"findingId": "F-1", "storageLayoutSafe": False}]}
    assert _load_prior_review(tmp_path, fallback) is fallback


def test_load_prior_review_falls_back_when_reviews_empty(tmp_path: Path) -> None:
    """An empty ``reviews`` on disk is not truthy, so the fallback is used."""
    _write_review(tmp_path, json.dumps({"reviews": []}))
    fallback = {"reviews": [{"findingId": "F-1"}]}
    assert _load_prior_review(tmp_path, fallback) is fallback


def test_load_prior_review_falls_back_when_corrupt(tmp_path: Path) -> None:
    """A corrupt file degrades to the fallback without raising."""
    _write_review(tmp_path, "not json at all")
    fallback = {"reviews": [{"findingId": "F-1"}]}
    assert _load_prior_review(tmp_path, fallback) is fallback


def test_load_prior_review_none_output_dir_returns_fallback() -> None:
    """A ``None`` output_dir cannot read disk, so the fallback is returned."""
    fallback = {"reviews": [{"findingId": "F-1"}]}
    assert _load_prior_review(None, fallback) is fallback


# ── #3905: an EVM Panic revert is an assertion outcome, not a setup error ──


def _reexecute_with(stdout: str, rc: int = 1) -> str:
    from audit_core.phases.p9_remediation.automated_remediation import (
        reexecute_poc,
    )

    with patch(MODULE, lambda *_a, **_k: SimpleNamespace(
            returncode=rc, stdout=stdout, stderr="")), \
            patch(WHICH, lambda _tool: "/usr/bin/forge"):
        return reexecute_poc(Path("."), {"command": "forge test --mt testExploit"})


def test_checked_arithmetic_panic_reads_as_neutralised() -> None:
    """Foundry prints a Solidity Panic(uint256) inside a failing test as
    `[FAIL: panic: ...]`. `"panic:"` was a setup-error signature, so the most
    common shape of an arithmetic fix read as `not-runnable`. (#3905)"""
    out = ("Ran 1 test for test/Exploit.t.sol:ExploitTest\n"
           "[FAIL: panic: arithmetic underflow or overflow (0x11)] "
           "testExploit() (gas: 41234)\n"
           "Suite result: FAILED. 0 passed; 1 failed; 0 skipped")
    assert _reexecute_with(out) == "exploit-neutralised"


def test_rust_tooling_panic_reads_as_not_runnable() -> None:
    out = ("thread 'main' panicked at crates/forge/src/lib.rs:12:5:\n"
           "called `Option::unwrap()` on a `None` value")
    assert _reexecute_with(out) == "not-runnable"
