"""
Phase 9A — Automated Remediation Verification

Fully automated checks after fixes are applied:
  9A.1 — Fix Verification          (diff analysis, PoC re-run, regression)
  9A.2 — Deployment Verification   (bytecode match, proxy wiring, params)
  9A.3 — Operational Readiness     (monitoring, emergency, multisig scan)
  9A.4 — Knowledge Capture         (bug patterns, scanner rules, invariants)
  9A.5 — Scanner Health            (aggregate hit rate, FP rate)

→ writes ``remediation.json``
"""

from __future__ import annotations

import json
import re
import shlex
from pathlib import Path

from audit_core.models import (
    DeploymentVerification,
    FixVerification,
    KnowledgeCaptured,
    OperationalReadiness,
    Remediation,
    ScannerHealth,
)
from audit_core.runner import log, run, save_raw, which

PHASE = "9A"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── 9A.1  Fix Verification ─────────────────────────────────────────────


def verify_fixes(
    repo: Path,
    findings: dict,
    *,
    fix_branch: str = "",
    base_branch: str = "",
    validated_findings: dict | None = None,
    skip_tools: bool = False,
) -> list[FixVerification]:
    """9A.1 — Verify each reported finding has a corresponding fix.

    Cross-references finding IDs against git log commit messages and
    diff hunks to determine fix status. When ``validated_findings`` carries
    proven PoCs, each one is re-executed against the patched code (#708).
    """
    finding_list = findings.get("findings", [])
    if not finding_list:
        _log("no findings to verify")
        return []

    # Collect fix commits
    fix_commits = _collect_fix_commits(repo, fix_branch, base_branch)
    poc_map = _poc_map(validated_findings or {})

    verifications: list[FixVerification] = []
    for f in finding_list:
        if not isinstance(f, dict):
            continue
        fid = f.get("id", f.get("findingId", ""))
        if not fid:
            continue
        v = _verify_single_fix(
            repo, fid, f, fix_commits,
            poc=poc_map.get(fid),
            skip_tools=skip_tools,
        )
        verifications.append(v)

    _log(f"verified {len(verifications)} fixes")
    return verifications


def _poc_map(validated_findings: dict) -> dict[str, dict]:
    """Map findingId → PoCInfo-shaped dict from validated findings."""
    out: dict[str, dict] = {}
    for e in validated_findings.get("findings") or []:
        if not isinstance(e, dict):
            continue
        # Key by sourceId (== the p4 finding id the fix set is keyed by);
        # the validated finding's own ``id`` is a separate CAND- id space, so
        # keying on it makes the PoC re-run join always miss.
        fid = e.get("sourceId") or e.get("id") or e.get("findingId") or ""
        poc = e.get("poc")
        if fid and isinstance(poc, dict):
            out[fid] = poc
    return out


# A non-zero exit means "the PoC did not pass", but that covers both a genuine
# post-fix revert AND a tooling failure (compile error, removed/renamed test,
# missing dependency). These signatures mark the latter, so a build break is
# reported ``not-runnable`` rather than mistaken for a neutralised exploit.
_POC_SETUP_ERROR_SIGNATURES = (
    "compiler error", "compilation failed", "failed to compile",
    "could not compile", "error: expected", "parsererror",
    "no tests to run", "no tests match", "0 tests", "no test suites",
    "command not found", "unknown command", "no such file",
    "cannot find", "modulenotfounderror", "importerror",
    "traceback (most recent call last)", "failed to resolve",
    "error: failed to", "setup failed", "panic:",
)


def reexecute_poc(
    repo: Path,
    poc: dict,
    *,
    skip_tools: bool = False,
) -> str:
    """#708 — re-execute a validated PoC against the patched code.

    In this pipeline a PoC test PASSES (exit 0) while the exploit still
    works; a correct fix should make it revert. Returns one of
    ``exploit-still-works`` / ``exploit-neutralised`` / ``not-runnable``.

    A non-zero exit is only read as ``exploit-neutralised`` when the test
    actually ran and failed; a compile/setup failure (the test never ran)
    returns ``not-runnable`` so a build break is not mistaken for a fix.
    """
    command = (poc.get("command") or "").strip()
    if skip_tools or not command:
        return "not-runnable"
    try:
        parts = shlex.split(command)
    except ValueError:
        return "not-runnable"
    if not parts or not which(parts[0]):
        return "not-runnable"
    try:
        result = run(parts, cwd=repo, timeout=180)
    except Exception:
        return "not-runnable"
    if result.returncode == 0:
        return "exploit-still-works"
    output = f"{getattr(result, 'stdout', '') or ''}\n{getattr(result, 'stderr', '') or ''}".lower()
    if any(sig in output for sig in _POC_SETUP_ERROR_SIGNATURES):
        return "not-runnable"
    return "exploit-neutralised"


def _collect_fix_commits(
    repo: Path, fix_branch: str, base_branch: str,
) -> list[dict]:
    """Get commits between base..fix branches referencing finding IDs."""
    if not (repo / ".git").is_dir():
        return []

    range_spec = ""
    if fix_branch and base_branch:
        range_spec = f"{base_branch}..{fix_branch}"
    elif fix_branch:
        range_spec = fix_branch

    cmd = ["git", "log", "--oneline", "--no-decorate"]
    if range_spec:
        cmd.append(range_spec)
    else:
        cmd.extend(["-50"])  # last 50 commits as fallback

    result = run(cmd, cwd=repo, timeout=15)
    if result.returncode != 0 or not result.stdout:
        return []

    commits: list[dict] = []
    for line in result.stdout.strip().splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) >= 2:
            commits.append({"hash": parts[0], "message": parts[1]})
        elif parts:
            commits.append({"hash": parts[0], "message": ""})
    return commits


def _verify_single_fix(
    repo: Path,
    finding_id: str,
    finding: dict,
    fix_commits: list[dict],
    *,
    poc: dict | None = None,
    skip_tools: bool = False,
) -> FixVerification:
    """Check if a fix commit exists for the given finding ID."""
    v = FixVerification(findingId=finding_id)

    # Search for commit referencing this finding ID
    fid_lower = finding_id.lower()
    for c in fix_commits:
        msg = c.get("message", "").lower()
        if fid_lower in msg or finding_id in msg:
            v.commitHash = c["hash"]
            v.status = "fix-identified"
            break
    else:
        v.status = "no-fix-found"
        return v

    # Check diff for whether the root-cause file was touched
    target_file = finding.get("file", "")
    if target_file and v.commitHash:
        result = run(
            ["git", "diff-tree", "--no-commit-id", "--name-only",
             "-r", v.commitHash],
            cwd=repo,
            timeout=10,
        )
        if result.returncode == 0 and result.stdout:
            changed = result.stdout.strip().splitlines()
            if any(target_file in f for f in changed):
                v.rootCauseAddressed = True

    # #708 — re-execute the validated PoC against the patched code.
    if poc:
        v.pocResult = reexecute_poc(repo, poc, skip_tools=skip_tools)

    # Re-run tests if forge is available
    if not skip_tools and which("forge") and (repo / "foundry.toml").exists():
        test_result = run(["forge", "test", "--fail-fast"], cwd=repo, timeout=180)
        if test_result.returncode == 0:
            v.regressionResult = "pass"
        else:
            v.regressionResult = "fail"

    return v


# ── 9A.2  Deployment Verification ──────────────────────────────────────


def verify_deployment(
    repo: Path,
    deployment_info: dict,
    *,
    skip_tools: bool = False,
) -> DeploymentVerification:
    """9A.2 — Verify deployment matches audited code.

    Checks bytecode match, proxy wiring, and parameters from
    deployment metadata.
    """
    dv = DeploymentVerification()

    # Extract expected commit from deployment info
    expected_commit = deployment_info.get("commitHash", "")
    if expected_commit and (repo / ".git").is_dir():
        result = run(["git", "rev-parse", "HEAD"], cwd=repo, timeout=10)
        if result.returncode == 0:
            actual = result.stdout.strip()
            dv.commitMatch = actual.lower().startswith(
                expected_commit.lower(),
            )

    # Check proxy wiring info
    dv.proxyWiring = deployment_info.get("proxyWiring", "")
    dv.initializerCalled = deployment_info.get("initializerCalled", False)
    dv.parametersCorrect = deployment_info.get("parametersCorrect", False)
    dv.verificationLinks = deployment_info.get("verificationLinks", [])

    # Bytecode match check
    addresses = deployment_info.get("addresses", {})
    if not skip_tools and addresses and which("cast"):
        dv.bytecodeMatch = _check_bytecode_match(
            repo, addresses, deployment_info,
        )

    _log("deployment verification complete")
    return dv


def _expected_bytecode_map(repo: Path, deployment_info: dict) -> dict[str, str]:
    """Build ``label → expected deployed-bytecode hex`` for the deployment.

    Prefers an explicit ``deployment_info['expectedBytecode']`` mapping
    (label → hex); fills any gaps from local Foundry / Hardhat build
    artefacts under ``out/``, keyed by contract name (the artefact filename
    stem). Returns an empty map when no baseline is available.
    """
    from audit_core.phases.p1_fingerprinting.similarity_fingerprint import (
        _extract_bytecode_from_artifact,
        _find_foundry_artifacts,
    )

    out: dict[str, str] = {}
    explicit = deployment_info.get("expectedBytecode")
    if isinstance(explicit, dict):
        for k, v in explicit.items():
            if isinstance(v, str) and v:
                out[str(k)] = v

    # Fill gaps from local build artefacts (out/<Name>.sol/<Name>.json).
    seen: dict[str, Path] = {}
    for art in _find_foundry_artifacts(repo):
        seen.setdefault(art.stem, art)
    for name, art in seen.items():
        if name in out:
            continue
        bc = _extract_bytecode_from_artifact(art)
        if bc:
            out[name] = bc
    return out


def _check_bytecode_match(
    repo: Path,
    addresses: dict,
    deployment_info: dict,
) -> bool:
    """Compare on-chain runtime bytecode with local compilation artefacts.

    For each address the deployed runtime bytecode is fetched via
    ``cast code`` and its metadata-normalised hash compared against the
    expected bytecode for that label (see :func:`_expected_bytecode_map`).

    Returns ``True`` only when at least one address was actually compared and
    every compared address matched. Returns ``False`` on any mismatch, on a
    ``cast``/RPC error, or when no expected bytecode is available to compare
    against — a missing baseline degrades to *unverified* (``False``) rather
    than being reported as a (false) match. Previously this returned ``True``
    whenever every address merely had non-empty on-chain code, never comparing
    anything. (#1217)
    """
    from audit_core.phases.p1_fingerprinting.similarity_fingerprint import (
        normalised_bytecode_hash,
    )

    rpc = deployment_info.get("rpcUrl", "")
    if not rpc:
        return False

    expected_map = _expected_bytecode_map(repo, deployment_info)

    compared = 0
    for label, addr in addresses.items():
        if not isinstance(addr, str) or not addr.startswith("0x"):
            continue

        expected = expected_map.get(str(label), "")
        expected_hash = normalised_bytecode_hash(expected) if expected else ""
        if not expected_hash:
            # No local baseline for this contract → the deployment cannot be
            # verified. Degrade to "unverified" instead of assuming a match.
            return False

        result = run(
            ["cast", "code", addr, "--rpc-url", rpc],
            cwd=repo,
            timeout=30,
        )
        if result.returncode != 0 or not result.stdout:
            return False
        on_chain = result.stdout.strip()
        if not on_chain or on_chain == "0x":
            return False
        if normalised_bytecode_hash(on_chain) != expected_hash:
            return False
        compared += 1

    return compared > 0


# ── 9A.3  Operational Readiness ─────────────────────────────────────────


def assess_operational_readiness(
    repo: Path,
    *,
    skip_tools: bool = False,
) -> OperationalReadiness:
    """9A.3 — Scan for operational readiness indicators."""
    op = OperationalReadiness()

    dirs = ["src", "contracts", "solidity", "protocol", "script", "deploy"]
    source_dirs = [repo / d for d in dirs if (repo / d).is_dir()]

    patterns = {
        "keyManagement": re.compile(
            r"Ownable|AccessControl|TimelockController|Gnosis",
            re.IGNORECASE,
        ),
        "emergencyProcedures": re.compile(
            r"Pausable|pause\s*\(|emergencyWithdraw|circuitBreaker",
            re.IGNORECASE,
        ),
        # (event extraction is done by the inline `emit\s+(\w+)` below, which
        # captures the event name; a separate capture-less pattern here was dead)
    }

    key_mgmt: list[str] = []
    emergency: list[str] = []
    events: set[str] = set()

    for d in source_dirs:
        for sol in sorted(d.rglob("*.sol")):
            try:
                text = sol.read_text(errors="replace")
            except OSError:
                continue
            try:
                rel = str(sol.relative_to(repo))
            except ValueError:
                rel = sol.name

            if patterns["keyManagement"].search(text):
                key_mgmt.append(rel)
            if patterns["emergencyProcedures"].search(text):
                emergency.append(rel)
            for m in re.finditer(r"emit\s+(\w+)\s*\(", text):
                events.add(m.group(1))

    if key_mgmt:
        op.keyManagement = f"Found access control in: {', '.join(key_mgmt[:5])}"
    if emergency:
        op.emergencyProcedures = (
            f"Found emergency patterns in: {', '.join(emergency[:5])}"
        )
    op.monitoring = sorted(events)[:20]  # cap at 20 event names

    _log("operational readiness assessed")
    return op


# ── 9A.4  Knowledge Capture ────────────────────────────────────────────


def capture_knowledge(
    findings: dict,
    test_results: dict,
) -> KnowledgeCaptured:
    """9A.4 — Extract reusable patterns from findings and test results."""
    kc = KnowledgeCaptured()

    # Bug patterns from finding titles/descriptions
    for f in findings.get("findings", []):
        if not isinstance(f, dict):
            continue
        title = f.get("title", "")
        severity = f.get("severity", "")
        if title:
            kc.bugPatterns.append(f"[{severity}] {title}")

    # Invariant templates from proven properties
    for prop in test_results.get("provenProperties", []):
        if isinstance(prop, dict):
            desc = prop.get("description", prop.get("property", ""))
            if desc:
                kc.invariantTemplates.append(desc)
        elif isinstance(prop, str):
            kc.invariantTemplates.append(prop)

    _log(f"captured {len(kc.bugPatterns)} bug patterns, "
         f"{len(kc.invariantTemplates)} invariant templates")
    return kc


# ── 9A.5  Scanner Health ───────────────────────────────────────────────


def compute_scanner_health(
    triage_results: dict,
    validated_findings: dict | None = None,
) -> ScannerHealth:
    """9A.5 — Compute scanner hit/FP rate.

    Hits are validated (proven) findings; false positives are discarded
    candidates. ``TriagedFinding`` has no ``status`` field, so counting it
    yields zero — partition validated-findings.json (``findings`` vs
    ``discarded``) instead.
    """
    sh = ScannerHealth()
    vf = validated_findings or {}

    confirmed = sum(
        1 for f in (vf.get("findings") or []) if isinstance(f, dict)
    )
    false_pos = sum(
        1 for d in (vf.get("discarded") or []) if isinstance(d, dict)
    )
    total = confirmed + false_pos
    if total == 0:
        # No validated-findings partition available — record the triage lead
        # count for visibility but leave the rates blank rather than a
        # misleading 0%.
        sh.totalRules = len(
            triage_results.get("findings")
            or triage_results.get("confirmedLeads")
            or []
        )
        return sh

    sh.totalRules = total
    sh.hitRate = f"{confirmed}/{total} ({100*confirmed//total}%)"
    sh.falsePositiveRate = f"{false_pos}/{total} ({100*false_pos//total}%)"

    _log(f"scanner health: {sh.hitRate} hit rate, {sh.falsePositiveRate} FP rate")
    return sh


# ── idempotent re-run: merge over the 9B/9C on-disk fields ────────────────

# Keys written by 9B (review) and 9C (statuses/residualRisks/signoff) that 9A
# does not own and must not clobber when re-run over an existing remediation.json.
_PRESERVE_9BC = ("review", "statuses", "residualRisks", "signoff")


def merge_remediation(existing: dict | None, rebuilt: dict) -> dict:
    """Merge a freshly-rebuilt 9A remediation over an existing remediation.json.

    9A (``remediation-check``) rebuilds the fix-verification / deployment report
    from scratch; a blind overwrite discarded the 9B review and the auditor's 9C
    statuses, residual risks, and sign-off written to the same file. 9A owns the
    whole ``fixes``/``deployment`` set (no per-id merge needed), so this refreshes
    those and preserves the 9B/9C fields (and any extra auditor keys) verbatim.
    Idempotent with no upstream change. (#1219)
    """
    if not existing:
        return rebuilt
    out = dict(rebuilt)
    for k in _PRESERVE_9BC:
        if k in existing:
            out[k] = existing[k]
    for k, v in existing.items():
        if k not in out:
            out[k] = v
    return out


# ── orchestrator ────────────────────────────────────────────────────────


def run_automated_remediation(
    repo: Path,
    findings: dict,
    *,
    deployment_info: dict | None = None,
    test_results: dict | None = None,
    triage_results: dict | None = None,
    validated_findings: dict | None = None,
    fix_branch: str = "",
    base_branch: str = "",
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> Remediation:
    """Phase 9A — Automated Remediation → Remediation.

    Runs five automated checks after fixes are applied:
      9A.1 — Fix Verification
      9A.2 — Deployment Verification
      9A.3 — Operational Readiness
      9A.4 — Knowledge Capture
      9A.5 — Scanner Health
    """
    _log("starting automated remediation verification")

    rem = Remediation()

    # 9A.1
    rem.fixes = verify_fixes(
        repo, findings,
        fix_branch=fix_branch,
        base_branch=base_branch,
        validated_findings=validated_findings,
        skip_tools=skip_tools,
    )
    if rem.fixes and output_dir:
        save_raw(output_dir, "fix-verification", json.dumps(
            [f.__dict__ for f in rem.fixes], indent=2,
        ))

    # 9A.2
    rem.deployment = verify_deployment(
        repo, deployment_info or {}, skip_tools=skip_tools,
    )

    # 9A.3
    rem.operationalReadiness = assess_operational_readiness(
        repo, skip_tools=skip_tools,
    )

    # 9A.4
    rem.knowledgeCaptured = capture_knowledge(
        findings, test_results or {},
    )

    # 9A.5
    rem.scannerHealth = compute_scanner_health(
        triage_results or {}, validated_findings or {}
    )

    _log("done")
    return rem
