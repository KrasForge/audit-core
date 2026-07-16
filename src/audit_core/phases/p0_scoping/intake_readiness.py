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

import os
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


# ── untrusted-input coercers ────────────────────────────────────────────────
# scope.json / engagement-terms.json are client-supplied and may be malformed:
# a bare ``[]``/``null`` where an object is expected, a ``null`` value on a key
# that is present, a list of strings where a list of objects is expected, etc.
# Every downstream access goes through one of these so a bad shape degrades to
# an empty default instead of raising (AttributeError / TypeError).


def _as_dict(value: object) -> dict:
    """Coerce an untrusted JSON value to a dict — ``{}`` for null/non-object."""
    return value if isinstance(value, dict) else {}


def _as_list(value: object) -> list:
    """Coerce an untrusted JSON value to a list — ``[]`` for null/non-array."""
    return value if isinstance(value, list) else []


def _as_str(value: object) -> str:
    """Coerce an untrusted JSON value to a str — ``""`` for null/non-string."""
    return value if isinstance(value, str) else ""


# ── untrusted-repo-safe filesystem helpers ──────────────────────────────────
# The doc scans below run over a checked-out, attacker-controlled repo. Guard
# the two DoS vectors: (1) a symlinked-directory cycle that spins recursive
# traversal into an infinite loop, and (2) a FIFO / device symlink named like a
# doc that makes a naive ``read_text`` hang or exhaust memory. These are
# count-only regex passes, so skipping symlinks/special files and bounding the
# read is a safe degradation.

_MAX_DOC_BYTES = 4 * 1024 * 1024  # cap untrusted doc reads so none can OOM


def _walk_suffix(root: Path, *suffixes: str):
    """Yield regular (non-symlink) files under ``root`` matching a suffix.

    Uses ``os.walk(followlinks=False)`` so a symlinked-directory cycle cannot
    loop forever, and skips symlinked / non-regular entries so a FIFO or device
    node is never handed on to be opened.
    """
    if not root.is_dir():
        return
    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
        for name in filenames:
            if suffixes and not name.endswith(suffixes):
                continue
            p = Path(dirpath) / name
            if p.is_symlink() or not p.is_file():
                continue
            yield p


def _read_text_safe(path: Path) -> str:
    """Read a regular file as text, bounded and symlink-safe. ``""`` on error.

    Skips symlinks and non-regular files (a FIFO / ``/dev/zero`` symlink would
    otherwise hang or exhaust memory) and caps the read so a giant untrusted
    doc cannot OOM the scan.
    """
    try:
        if path.is_symlink() or not path.is_file():
            return ""
        with path.open("r", errors="replace") as fh:
            return fh.read(_MAX_DOC_BYTES)
    except OSError:
        return ""


def _safe_repo_path(repo: Path, rel: object) -> Path | None:
    """``repo / rel`` only when ``rel`` is a contained repo-relative path.

    Rejects non-strings, absolute paths and any ``..`` component so an in-scope
    entry cannot point the scan at a file outside the repository.
    """
    if not isinstance(rel, str) or not rel:
        return None
    candidate = Path(rel)
    if candidate.is_absolute() or ".." in candidate.parts:
        return None
    return repo / candidate


# ── kickoff questionnaire scaffold ──────────────────────────────────────────

def build_questionnaire(scope: dict) -> dict:
    """Seed the kickoff questionnaire from scope; blanks are client to fill."""
    scope = _as_dict(scope)
    target = _as_dict(scope.get("target"))
    eng = _as_dict(scope.get("engagement"))
    source = _as_dict(scope.get("source"))
    return {
        "protocolPurpose": "",
        "protocolTypes": [],
        # Engagement entry point — the bounty competition link, then the repo
        # link (recorded by the Phase 0.0 engagement_source step).
        "bountyCompetitionUrl": _as_str(source.get("competitionUrl")),
        "githubRepoUrl": (_as_str(source.get("repositoryUrl"))
                          or _as_str(target.get("repository"))),
        "platform": _as_str(source.get("platform")) or _as_str(eng.get("platform")),
        "commit": _as_str(target.get("commit")),
        "inScope": _as_list(scope.get("inScope")),
        "outOfScope": _as_list(scope.get("outOfScope")),
        "deploymentTargets": [c.get("name", "") for c in
                              _as_list(scope.get("chains"))
                              if isinstance(c, dict) and c.get("name")],
        "trustedActors": [a.get("name", "") for a in
                          _as_list(scope.get("actors"))
                          if isinstance(a, dict)
                          and _as_str(a.get("trustLevel")).lower() == "trusted"],
        "coreInvariants": [],
        "previousAudits": [a.get("url", "") for a in
                           _as_list(scope.get("previousAudits"))
                           if isinstance(a, dict) and a.get("url")],
        "knownIssues": [k.get("title", "") for k in
                        _as_list(scope.get("knownIssues"))
                        if isinstance(k, dict) and k.get("title")],
        "priorIncidents": "",
        "specAvailable": "",  # none | partial | full
        "natspecCoverage": "",  # none | partial | full
        "externalIntegrations": [d.get("name", "") for d in
                                 _as_list(scope.get("dependencies"))
                                 if isinstance(d, dict) and d.get("name")],
        "nonStandardTokens": "",
        "authorizedContacts": [],
        "client": _as_str(eng.get("client")),
    }


# ── documentation-readiness gate ────────────────────────────────────────────

_SPEC_GLOBS = ("whitepaper*", "spec*", "SPEC*", "*.spec.md", "docs/spec*")
_DIAGRAM_EXT = (".png", ".svg", ".drawio", ".excalidraw")
# A markdown under docs/ counts as a spec only when its name reads like one — a
# stray CONTRIBUTING.md / CHANGELOG.md must not satisfy the spec gate.
_SPEC_DOC_NAME_RE = re.compile(
    r"whitepaper|spec|design|architecture|protocol|overview", re.IGNORECASE)


def _has_spec(repo: Path) -> bool:
    for pat in _SPEC_GLOBS:
        if any(repo.glob(pat)) or any(repo.glob(f"**/{pat}")):
            return True
    # A top-level markdown whose name reads like a spec (Architecture.md,
    # Design.md, Protocol.md …) counts too — the case-sensitive globs above only
    # catch ``spec*``/``SPEC*``/``whitepaper*``, so apply the same semantic,
    # case-insensitive name match used for docs/ to the repo root as well.
    for md in repo.glob("*.md"):
        if md.is_file() and _SPEC_DOC_NAME_RE.search(md.stem):
            return True
    docs = repo / "docs"
    if docs.is_dir():
        for md in _walk_suffix(docs, ".md"):
            if _SPEC_DOC_NAME_RE.search(md.stem):
                return True
    return False


def _has_diagram(repo: Path) -> bool:
    if any(_walk_suffix(repo, *_DIAGRAM_EXT)):
        return True
    # A Mermaid block in any markdown counts as an architecture diagram.
    for md in _walk_suffix(repo, ".md"):
        if "```mermaid" in _read_text_safe(md):
            return True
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
    for md in _walk_suffix(repo, ".md"):
        if _THREAT_MODEL_NAME_RE.search(md.name):
            return True
        if _THREAT_MODEL_PROSE_RE.search(_read_text_safe(md)):
            return True
    return False


def _natspec_coverage(repo: Path, scope: dict) -> str:
    """none | partial | full — fraction of in-scope files carrying NatSpec."""
    in_scope = _as_list(_as_dict(scope).get("inScope"))
    if in_scope:
        files = [p for p in (_safe_repo_path(repo, f) for f in in_scope)
                 if p is not None]
    else:
        files = [p for d in ("src", "contracts") if (repo / d).is_dir()
                 for p in _walk_suffix(repo / d, ".sol")]
    files = [f for f in files if f.is_file() and f.suffix == ".sol"]
    if not files:
        return ""
    documented = 0
    natspec = re.compile(r"///|/\*\*|@notice|@dev|@param")
    for f in files:
        if natspec.search(_read_text_safe(f)):
            documented += 1
    ratio = documented / len(files)
    if ratio >= 0.8:
        return "full"
    if ratio >= 0.3:
        return "partial"
    return "none"


def _has_runnable_tests(repo: Path) -> bool:
    # EVM: a Foundry/Hardhat config plus a discoverable test directory. Both the
    # singular ``test/`` (Foundry) and plural ``tests/`` (Hardhat) layouts are
    # checked for every suite extension — a Hardhat/TS project whose tests live
    # in ``tests/*.ts`` must not fail the runnable-tests gate.
    evm_config = (repo / "foundry.toml").is_file() or any(
        (repo / n).is_file() for n in
        ("hardhat.config.js", "hardhat.config.ts"))
    evm_tests = any(
        (repo / d).is_dir() and any((repo / d).rglob(g))
        for d in ("test", "tests")
        for g in ("*.sol", "*.ts", "*.js"))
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
    if any(_walk_suffix(tests_dir, ".rs")):
        return True
    test_marker = re.compile(r"#\[\s*(?:cfg\(\s*test\s*\)|test)\s*\]")
    search_root = repo / "src" if (repo / "src").is_dir() else repo
    for rs in _walk_suffix(search_root, ".rs"):
        if "target" in rs.parts:
            continue
        if test_marker.search(_read_text_safe(rs)):
            return True
    return False


def _has_deploy_scripts(repo: Path) -> bool:
    for d in ("script", "scripts", "deploy"):
        sub = repo / d
        if sub.is_dir() and (any(sub.rglob("*.s.sol")) or any(sub.rglob("*.ts"))
                             or any(sub.rglob("*.js"))):
            return True
    return False


# Moving refs that never count as a locked commit.
_MOVING_REFS = ("latest", "main", "master", "head")
# A pinned revision id: a hex object hash — sha1 short (>=7) through sha256
# full (64 hex). The old ``{7,40}`` cap misread a 64-hex sha256 commit as a
# moving ref.
_SHA_RE = re.compile(r"[0-9a-f]{7,64}")
# A version / release tag: an optional name prefix followed by a numeric
# version, e.g. "v2.0.0", "1.2.3", "release-1.0", "audit/v3". A tag pins an
# exact revision just as a SHA does, so it must count as locked whether it sits
# in the commit field or the branch field.
_TAG_RE = re.compile(r"(?:^|[\-_/])v?\d+(?:[.\-]\w+)*$")


def _locked_commit(scope: dict) -> bool:
    target = _as_dict(_as_dict(scope).get("target"))
    commit = _as_str(target.get("commit")).strip().lower()
    # A real SHA (7..64 hex) or an explicit tag in the commit field locks it.
    if commit and commit not in _MOVING_REFS:
        if _SHA_RE.fullmatch(commit) or _TAG_RE.search(commit):
            return True
    # Otherwise fall back to the branch field — a version/release tag there pins
    # an exact revision just as a SHA does, and must be honoured even when the
    # commit field is empty or holds a moving ref (main/master/HEAD/latest).
    branch = _as_str(target.get("branch")).strip().lower()
    return bool(_TAG_RE.search(branch))


def compute_readiness(
    repo: Path, scope: dict, terms: dict | None,
) -> DocumentationReadiness:
    """Score each readiness item and derive the gate + blocking gaps."""
    scope = _as_dict(scope)
    fp = _as_str(_as_dict(scope.get("target")).get("framework"))
    complex_system = fp != "soroban" and len(_as_list(scope.get("inScope"))) > 15

    natspec = _natspec_coverage(repo, scope)
    signed = bool(_as_dict(terms).get("signedBeforeTechnicalWork", False))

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
    """Build the ``Intake`` model — questionnaire scaffold + readiness gate.

    ``output_dir`` is accepted for signature parity with the sibling p0
    ``run_*`` entrypoints — the caller persists ``intake.json`` into it; this
    function computes the model in memory and writes nothing.
    """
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
