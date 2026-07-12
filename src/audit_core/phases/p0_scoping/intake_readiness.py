"""
Phase 0.9 — Client Intake & Documentation-Readiness Gate

The operational front-end to Phase 0: a structured kickoff questionnaire plus a
documentation-readiness gate that decides whether the engagement is ready to
start. Backs the "starting review before scope is locked" mistake. Emits
``intake.json``.

The questionnaire is a scaffold (client fills it async); the readiness gate is
computed by scanning the repo for the artifacts Phase 1 depends on.
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.models import (
    DocumentationReadiness,
    Intake,
    ReadinessItem,
)
from audit_core.runner import log

PHASE = "0.9"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── kickoff questionnaire scaffold ──────────────────────────────────────────

def build_questionnaire(scope: dict) -> dict:
    """Seed the kickoff questionnaire from scope; blanks are client to fill."""
    target = scope.get("target", {})
    eng = scope.get("engagement", {})
    return {
        "protocolPurpose": "",
        "protocolTypes": [],
        "commit": target.get("commit", ""),
        "inScope": scope.get("inScope", []),
        "outOfScope": scope.get("outOfScope", []),
        "deploymentTargets": [c.get("name", "") for c in scope.get("chains", [])
                              if c.get("name")],
        "trustedActors": [a.get("name", "") for a in scope.get("actors", [])
                          if a.get("trustLevel", "").lower() == "trusted"],
        "coreInvariants": [],
        "previousAudits": [a.get("url", "") for a in
                           scope.get("previousAudits", []) if a.get("url")],
        "knownIssues": [k.get("title", "") for k in
                        scope.get("knownIssues", []) if k.get("title")],
        "priorIncidents": "",
        "specAvailable": "",  # none | partial | full
        "natspecCoverage": "",  # none | partial | full
        "externalIntegrations": [d.get("name", "") for d in
                                 scope.get("dependencies", []) if d.get("name")],
        "nonStandardTokens": "",
        "authorizedContacts": [],
        "client": eng.get("client", ""),
    }


# ── documentation-readiness gate ────────────────────────────────────────────

_SPEC_GLOBS = ("whitepaper*", "spec*", "SPEC*", "*.spec.md", "docs/spec*")
_DIAGRAM_EXT = (".png", ".svg", ".drawio", ".excalidraw")


def _has_spec(repo: Path) -> bool:
    for pat in _SPEC_GLOBS:
        if any(repo.glob(pat)) or any(repo.glob(f"**/{pat}")):
            return True
    docs = repo / "docs"
    return docs.is_dir() and any(docs.rglob("*.md"))


def _has_diagram(repo: Path) -> bool:
    for ext in _DIAGRAM_EXT:
        if any(repo.rglob(f"*{ext}")):
            return True
    # A Mermaid block in any markdown counts as an architecture diagram.
    for md in repo.rglob("*.md"):
        try:
            if "```mermaid" in md.read_text(errors="replace"):
                return True
        except OSError:
            continue
    return False


# A documented adversary / threat model — a file named for one, or a markdown
# doc whose prose names the concepts a threat model is made of. Backs class-36
# row 36.3 (no threat-model documentation) via the process-defect emitter.
_THREAT_MODEL_NAME_RE = re.compile(r"threat[\s_-]*model", re.IGNORECASE)
_THREAT_MODEL_PROSE_RE = re.compile(
    r"threat model|attacker model|adversary model|trust assumption|\bSTRIDE\b",
    re.IGNORECASE,
)


def _has_threat_model(repo: Path) -> bool:
    for md in repo.rglob("*.md"):
        if _THREAT_MODEL_NAME_RE.search(md.name):
            return True
        try:
            if _THREAT_MODEL_PROSE_RE.search(md.read_text(errors="replace")):
                return True
        except OSError:
            continue
    return False


def _natspec_coverage(repo: Path, scope: dict) -> str:
    """none | partial | full — fraction of in-scope files carrying NatSpec."""
    in_scope = scope.get("inScope", [])
    files = ([repo / f for f in in_scope] if in_scope else
             [p for d in ("src", "contracts") if (repo / d).is_dir()
              for p in (repo / d).rglob("*.sol")])
    files = [f for f in files if f.is_file() and f.suffix == ".sol"]
    if not files:
        return ""
    documented = 0
    natspec = re.compile(r"///|/\*\*|@notice|@dev|@param")
    for f in files:
        try:
            if natspec.search(f.read_text(errors="replace")):
                documented += 1
        except OSError:
            continue
    ratio = documented / len(files)
    if ratio >= 0.8:
        return "full"
    if ratio >= 0.3:
        return "partial"
    return "none"


def _has_runnable_tests(repo: Path) -> bool:
    # EVM: a Foundry/Hardhat config plus a discoverable test directory.
    evm_config = (repo / "foundry.toml").is_file() or any(
        (repo / n).is_file() for n in
        ("hardhat.config.js", "hardhat.config.ts"))
    evm_tests = any(
        (repo / d).is_dir() and any((repo / d).rglob(g))
        for d, g in (("test", "*.sol"), ("test", "*.ts"),
                     ("tests", "*.sol"), ("test", "*.js")))
    if evm_config and evm_tests:
        return True
    # Rust / Soroban: a Cargo manifest plus a `cargo test` suite — either a
    # top-level tests/ dir with .rs files or an inline #[test]/#[cfg(test)] in
    # the crate sources. Phase 0 fully supports Soroban, so a passing cargo-test
    # target must not fail the runnable-tests gate. (#890)
    if (repo / "Cargo.toml").is_file() and _has_rust_tests(repo):
        return True
    return False


def _has_rust_tests(repo: Path) -> bool:
    """True when the repo has a Rust test suite (integration or inline unit)."""
    tests_dir = repo / "tests"
    if tests_dir.is_dir() and any(tests_dir.rglob("*.rs")):
        return True
    test_marker = re.compile(r"#\[\s*(?:cfg\(\s*test\s*\)|test)\s*\]")
    search_root = repo / "src" if (repo / "src").is_dir() else repo
    for rs in search_root.rglob("*.rs"):
        if "target" in rs.parts:
            continue
        try:
            if test_marker.search(rs.read_text(errors="replace")):
                return True
        except OSError:
            continue
    return False


def _has_deploy_scripts(repo: Path) -> bool:
    for d in ("script", "scripts", "deploy"):
        sub = repo / d
        if sub.is_dir() and (any(sub.rglob("*.s.sol")) or any(sub.rglob("*.ts"))
                             or any(sub.rglob("*.js"))):
            return True
    return False


def _locked_commit(scope: dict) -> bool:
    commit = scope.get("target", {}).get("commit", "").strip().lower()
    if not commit or commit in ("latest", "main", "master", "head"):
        return False
    # A real SHA (>=7 hex) or an explicit tag counts as locked.
    return bool(re.fullmatch(r"[0-9a-f]{7,40}", commit)) or bool(
        scope.get("target", {}).get("branch", "").startswith("v"))


def compute_readiness(
    repo: Path, scope: dict, terms: dict | None,
) -> DocumentationReadiness:
    """Score each readiness item and derive the gate + blocking gaps."""
    fp = scope.get("target", {}).get("framework", "")
    complex_system = fp != "soroban" and len(scope.get("inScope", [])) > 15

    natspec = _natspec_coverage(repo, scope)
    signed = bool((terms or {}).get("signedBeforeTechnicalWork", False))

    checks: list[tuple[str, bool, bool, str]] = [
        ("spec/whitepaper", _has_spec(repo), complex_system,
         "spec-drift review needs a spec to drift from"),
        ("architecture diagram", _has_diagram(repo), False,
         "or small enough to map in 0.6"),
        ("threat model", _has_threat_model(repo), False,
         "a documented adversary/threat model to audit the design against"),
        ("NatSpec on core contracts",
         natspec in ("partial", "full"), False,
         f"coverage: {natspec or 'unknown'}"),
        ("runnable tests", _has_runnable_tests(repo), True,
         "Phase 1 depends on a runnable env"),
        ("deployment scripts", _has_deploy_scripts(repo), False,
         "init/proxy wiring is attack surface"),
        ("locked commit", _locked_commit(scope), True,
         "an exact SHA/tag, not 'latest main'"),
        ("signed terms", signed, True,
         "engagement-terms.signedBeforeTechnicalWork=true"),
    ]

    items: list[ReadinessItem] = []
    blocking: list[str] = []
    for name, passed, blocks, detail in checks:
        items.append(ReadinessItem(
            item=name, passed=passed, blocking=blocks, detail=detail))
        if not passed and blocks:
            blocking.append(f"{name} — {detail}")

    gate = "pass" if not blocking else "fail"
    return DocumentationReadiness(
        items=items, gate=gate, blockingGaps=blocking)


def run_intake(
    repo: Path,
    scope: dict,
    terms: dict | None = None,
    *,
    output_dir: Path | None = None,
) -> Intake:
    """Build intake.json — questionnaire scaffold + documentation-readiness gate."""
    _log("starting client intake / readiness gate")
    intake = Intake()
    intake.questionnaire = build_questionnaire(scope)
    intake.documentationReadiness = compute_readiness(repo, scope, terms)

    dr = intake.documentationReadiness
    _log(
        f"readiness gate={dr.gate}, "
        f"passed={sum(1 for i in dr.items if i.passed)}/{len(dr.items)}, "
        f"blocking={len(dr.blockingGaps)}"
    )
    if dr.gate == "fail":
        intake.notes = ("readiness gate FAIL — do not start the clock; "
                        "return blocking gaps to the client")
    return intake
