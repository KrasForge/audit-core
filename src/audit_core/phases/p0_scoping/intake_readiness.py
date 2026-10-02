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

from audit_core import jev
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

# Directory components holding code the client did not write: vendored
# dependencies, build output, VCS internals. The gates below ask whether the
# *audited protocol* documented and tested itself, so a dependency's answer is
# never the target's — a vendored ``node_modules/jasmine/spec/`` passed the
# blocking spec gate and a `lib/openzeppelin-contracts/SECURITY.md` mentioning
# "threat model" suppressed the class-36 row 36.3 finding this gate feeds.
# Same intent as scope_recon's `_NON_SOURCE_DIRS`/`_BUILD_OUTPUT_DIRS`, minus
# the test/script dirs the readiness checks themselves have to look inside.
# Pruning them also removes the dependency-tree read cost. (#2632)
_VENDORED_DIRS = {
    "node_modules", "lib", "vendor", "target", ".cargo", ".git", "out",
    "cache", "artifacts", "typechain", "typechain-types", "coverage",
    "broadcast", ".venv", "venv",
}


def _walk_suffix(root: Path, *suffixes: str):
    """Yield regular (non-symlink) files under ``root`` matching a suffix.

    Uses ``os.walk(followlinks=False)`` so a symlinked-directory cycle cannot
    loop forever, and skips symlinked / non-regular entries so a FIFO or device
    node is never handed on to be opened. Vendored / build-output trees are
    pruned in place so no scan answers a question about the audited protocol
    with a dependency's files. (#2632)
    """
    if not root.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d.lower() not in _VENDORED_DIRS]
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

def _prior_audit_status(scope: dict) -> str:
    """``found-and-read`` | ``found-but-not-fetched`` | ``none-found``. (#3493)

    "None found" is a measurement claim and was made without a search: a target
    that links its report rather than vendoring it could not match a discovery
    surface limited to local ``*known*.md``. The distinction that matters
    downstream is whether the finding set was screened against a prior audit or
    merely not screened.
    """
    audits = [a for a in _as_list(scope.get("previousAudits")) if isinstance(a, dict)]
    if not audits:
        return "none-found"
    if _as_list(scope.get("knownIssues")):
        return "found-and-read"
    return "found-but-not-fetched"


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
        # Both homes: a vendored report carries `reportPath` and no `url`, so
        # keying on `url` alone reported "no prior audits" for a repo that
        # ships one. (#3493)
        "previousAudits": [
            _as_str(a.get("url")) or _as_str(a.get("reportPath"))
            for a in _as_list(scope.get("previousAudits"))
            if isinstance(a, dict) and (a.get("url") or a.get("reportPath"))
        ],
        # Three states, not two. With discovery limited to local `*known*.md`
        # the gate said "no prior audits" when the truthful statement was "not
        # searched for" -- the same unmeasured-rendered-as-measured pattern the
        # rest of the pipeline keeps fixing, and it made a downstream report
        # declare that duplicate-of-prior-audit status could not be evaluated,
        # which is a self-inflicted limitation. (#3493)
        "priorAuditStatus": _prior_audit_status(scope),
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

_DIAGRAM_EXT = (".png", ".svg", ".drawio", ".excalidraw")
# A doc counts as a spec only when its name reads like one — a stray
# CONTRIBUTING.md / CHANGELOG.md must not satisfy the spec gate.
_SPEC_DOC_NAME_RE = re.compile(
    r"whitepaper|spec|design|architecture|protocol|overview", re.IGNORECASE)
# A spec is as often a PDF as a markdown file, and Sphinx / AsciiDoc repos ship
# .rst / .adoc — the old case-sensitive glob list (``whitepaper*``, ``spec*``,
# ``SPEC*``) plus a markdown-only name match never saw ``docs/Whitepaper.pdf``
# or ``docs/Design.rst``, failing the blocking spec gate on a target that has a
# whitepaper. (#2859)
_SPEC_DOC_SUFFIXES = (".md", ".markdown", ".rst", ".adoc", ".txt", ".pdf",
                      ".html", ".docx", ".tex")


def _has_spec(repo: Path) -> bool:
    """True when a doc whose *name* reads like a spec exists in the repo.

    One case-insensitive name match over every doc-ish file in the audited tree
    replaces the old glob list: those globs also matched *directories* (a
    vendored ``node_modules/jasmine/spec/`` satisfied the gate, #2632) and were
    case-sensitive and markdown-only (#2859).
    """
    for doc in _walk_suffix(repo, *_SPEC_DOC_SUFFIXES):
        if _SPEC_DOC_NAME_RE.search(doc.stem):
            return True
    return False


# An image only evidences architecture documentation when it looks like one.
# Counting any .png/.svg anywhere meant a logo (or a dependency's badge) passed
# the 'architecture diagram' item, which suppressed the class-36 row 36.2
# finding readiness_findings emits from it. (#2862)
_DIAGRAM_NAME_RE = re.compile(
    r"architect|diagram|flow|overview|design|sequence|topology|schema|"
    r"component|state[\s_-]*machine", re.IGNORECASE)
_BRANDING_NAME_RE = re.compile(
    r"logo|brand|icon|badge|banner|favicon|avatar|screenshot", re.IGNORECASE)
_DIAGRAM_SOURCE_EXT = (".drawio", ".excalidraw")
_DOC_DIRS = {"docs", "doc", "documentation"}


def _looks_like_diagram(repo: Path, path: Path) -> bool:
    """True when an image reads as architecture documentation, not branding."""
    if _BRANDING_NAME_RE.search(path.stem):
        return False
    # A diagram-editor source is a diagram by format, wherever it lives.
    if path.suffix in _DIAGRAM_SOURCE_EXT:
        return True
    if _DIAGRAM_NAME_RE.search(path.stem):
        return True
    # Otherwise it has to be documentation by placement: an image inside the
    # docs tree illustrates the docs; one in assets/ next to the logo does not.
    return bool({p.lower() for p in path.relative_to(repo).parts[:-1]}
                & _DOC_DIRS)


def _has_diagram(repo: Path) -> bool:
    for img in _walk_suffix(repo, *_DIAGRAM_EXT):
        if _looks_like_diagram(repo, img):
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


# Directory names a test suite lives in — singular ``test/`` (Foundry, Rust
# unit layout) and plural ``tests/`` (Hardhat, Cargo integration tests).
_TEST_DIR_NAMES = {"test", "tests"}
_EVM_CONFIGS = ("foundry.toml", "hardhat.config.js", "hardhat.config.ts",
                "hardhat.config.cjs", "hardhat.config.mjs")


def _find_manifest(repo: Path, *names: str) -> bool:
    """True when one of ``names`` exists anywhere in the audited tree.

    Monorepos and the standard Soroban multi-contract layout keep the manifest
    next to the crate/package (``contracts/token/Cargo.toml``,
    ``contracts/foundry.toml``); the old root-only ``is_file()`` probe read
    those as "no build system" and spuriously failed the *blocking*
    runnable-tests gate on a target where ``cargo test`` runs. Vendored copies
    are pruned by ``_walk_suffix``. (#2850)
    """
    wanted = {n.lower() for n in names}
    return any(p.name.lower() in wanted for p in _walk_suffix(repo))


def _in_test_dir(repo: Path, path: Path) -> bool:
    """True when ``path`` sits under a ``test``/``tests`` directory."""
    return bool({p.lower() for p in path.relative_to(repo).parts[:-1]}
                & _TEST_DIR_NAMES)


def _has_runnable_tests(repo: Path) -> bool:
    # EVM: a Foundry/Hardhat config plus a discoverable test directory. Both the
    # singular ``test/`` (Foundry) and plural ``tests/`` (Hardhat) layouts are
    # checked for every suite extension — a Hardhat/TS project whose tests live
    # in ``tests/*.ts`` must not fail the runnable-tests gate. Config and suite
    # are looked for at any depth so a monorepo package counts. (#2850)
    if _find_manifest(repo, *_EVM_CONFIGS) and _has_evm_tests(repo):
        return True
    # Rust / Soroban: a Cargo manifest plus a `cargo test` suite — either a
    # tests/ dir with .rs files or an inline #[test]/#[cfg(test)] in the crate
    # sources. Phase 0 fully supports Soroban, so a passing cargo-test target
    # must not fail the runnable-tests gate. (#890)
    if _find_manifest(repo, "Cargo.toml") and _has_rust_tests(repo):
        return True
    return False


def _has_evm_tests(repo: Path) -> bool:
    """True when a ``test``/``tests`` dir anywhere holds a suite file."""
    return any(_in_test_dir(repo, p)
               for p in _walk_suffix(repo, ".sol", ".ts", ".js"))


def _has_rust_tests(repo: Path) -> bool:
    """True when the repo has a Rust test suite (integration or inline unit).

    Both passes run over the whole audited tree — ``target/`` and the other
    vendored dirs are pruned by ``_walk_suffix`` — so a sub-crate layout counts
    the same as a root crate. (#2850)
    """
    test_marker = re.compile(r"#\[\s*(?:cfg\(\s*test\s*\)|test)\s*\]")
    for rs in _walk_suffix(repo, ".rs"):
        if _in_test_dir(repo, rs):
            return True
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
# A version / release tag: an optional name prefix followed by a dotted numeric
# version, e.g. "v2.0.0", "1.2.3", "release-1.0", "audit/v1.2", "v1.2.3-rc1". A
# tag pins an exact revision just as a SHA does, so it counts as locked in
# either the commit or the branch field — but it is matched with ``fullmatch``
# against a release shape now. The old ``search`` for "ends in a number" read
# ordinary *moving* branches ("audit-2024", "feature/issue-123", "sprint-3",
# "chore/bump-openzeppelin-5") as pinned revisions, i.e. it passed the blocking
# item precisely in the case the item exists to catch. A single-component ref
# ("release/v2") is ambiguous between a tag and a long-lived branch, so it is
# withheld rather than guessed. (#2856)
_TAG_RE = re.compile(
    r"(?:(?:v|ver|rel|release|audit|tag)[-_/]?)?v?\d+(?:\.\d+){1,3}"
    r"(?:[-.+]\w+)*")


def _locked_commit(scope: dict) -> bool:
    target = _as_dict(_as_dict(scope).get("target"))
    commit = _as_str(target.get("commit")).strip().lower()
    # A real SHA (7..64 hex) or an explicit tag in the commit field locks it.
    if commit and commit not in _MOVING_REFS:
        if _SHA_RE.fullmatch(commit) or _TAG_RE.fullmatch(commit):
            return True
    # Otherwise fall back to the branch field — a version/release tag there pins
    # an exact revision just as a SHA does, and must be honoured even when the
    # commit field is empty or holds a moving ref (main/master/HEAD/latest).
    branch = _as_str(target.get("branch")).strip().lower()
    return bool(_TAG_RE.fullmatch(branch))


#: In-scope file count above which a missing spec becomes *blocking*.
_COMPLEX_INSCOPE_THRESHOLD = 15
#: Per-framework overrides. Rust spreads a protocol over many more, smaller
#: files than Solidity does, so a Soroban in-scope list is inflated relative to
#: an EVM one and its escalation point sits higher. This replaces the blanket
#: ``fp != "soroban"`` carve-out, which exempted an arbitrarily large Soroban
#: engagement from the spec requirement with nothing recording that as policy.
#: (#2975)
_COMPLEX_INSCOPE_THRESHOLD_BY_FRAMEWORK = {"soroban": 40}


def _roe_gate_state(terms: dict | None) -> tuple[bool, bool, str]:
    """``(passed, blocking, detail)`` for the Phase-0.8 rules-of-engagement gate.

    ``signedBeforeTechnicalWork`` says nothing about the other RoE blockers (NDA,
    disclosure policy, security contact, safe harbor, escalation path), so an
    engagement whose 0.8 gate FAILED still passed intake and the two artefacts
    contradicted each other — intake said "you may start", RoE said live and
    privileged access is blocked. (#2978)

    When no ``roeGate`` was recorded at all the verdict cannot be established, so
    the item is reported unpassed but *not* blocking: an unknown must read as
    unknown, neither a clean pass nor a fabricated blocker.
    """
    terms = _as_dict(terms)
    gate = _as_str(terms.get("roeGate")).strip().lower()
    if not gate:
        return False, False, ("engagement-terms.roeGate not recorded. "
                              "Run Phase 0.8 (engagement-terms)")
    if gate == "pass":
        return True, True, "engagement-terms.roeGate=pass"
    gaps = [g for g in _as_list(terms.get("blockingGaps")) if isinstance(g, str)]
    detail = f"engagement-terms.roeGate={gate}"
    if gaps:
        detail += ": " + "; ".join(gaps[:3])
        if len(gaps) > 3:
            detail += f"; +{len(gaps) - 3} more"
    return False, True, detail


def compute_readiness(
    repo: Path, scope: dict, terms: dict | None,
    *, doc_answers: dict[str, tuple[bool, dict, str]] | None = None,
) -> DocumentationReadiness:
    """Score each readiness item and derive the gate + blocking gaps.

    *doc_answers* maps a document item (``spec/whitepaper``, ``architecture
    diagram``, ``threat model``) to ``(passed, jev record, detail suffix)``
    from the typed-model pass (#3786). ``None``, the keyless default, keeps
    the name/regex checks exactly as they were.
    """
    scope = _as_dict(scope)
    fp = _as_str(_as_dict(scope.get("target")).get("framework")).strip().lower()
    threshold = _COMPLEX_INSCOPE_THRESHOLD_BY_FRAMEWORK.get(
        fp, _COMPLEX_INSCOPE_THRESHOLD)
    complex_system = len(_as_list(scope.get("inScope"))) > threshold

    natspec = _natspec_coverage(repo, scope)
    signed = bool(_as_dict(terms).get("signedBeforeTechnicalWork", False))
    roe_passed, roe_blocking, roe_detail = _roe_gate_state(terms)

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
        ("RoE gate", roe_passed, roe_blocking, roe_detail),
    ]

    items: list[ReadinessItem] = []
    blocking: list[str] = []
    for name, passed, blocks, detail in checks:
        record: dict = {}
        if doc_answers and name in doc_answers:
            passed, record, suffix = doc_answers[name]
            detail = "; ".join(filter(None, [detail, suffix]))
        items.append(ReadinessItem(
            item=name, passed=passed, blocking=blocks, detail=detail, jev=record))
        if not passed and blocks:
            blocking.append(f"{name}: {detail}")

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
    doc_answers = None
    if output_dir is not None and jev.enabled():
        # Name patterns guess what a document is; the model reads it. A logo
        # stops passing as a diagram (#2862). Off: unchanged. (#3786)
        doc_answers = jev_doc_checks(repo, scope, output_dir)
        # Pre-fill three answers for the client to confirm. (#3790)
        prefill_questionnaire(intake.questionnaire, repo, scope, output_dir,
                              doc_answers)
    intake.documentationReadiness = compute_readiness(
        repo, scope, terms, doc_answers=doc_answers)

    dr = intake.documentationReadiness
    _log(
        f"readiness gate={dr.gate}, "
        f"passed={sum(1 for i in dr.items if i.passed)}/{len(dr.items)}, "
        f"blocking={len(dr.blockingGaps)}"
    )
    if dr.gate == "fail":
        intake.notes = ("readiness gate FAIL: do not start the clock. "
                        "Return the blocking gaps to the client")
    return intake


# ── typed-model consumers (Jev): 0.13, 0.14 ────────────────────────────────

DOC_QUESTIONS = {
    "spec": jev.Noul(
        "Is this document a specification or whitepaper of the protocol: a "
        "description of what the contracts must do, their state and rules?"),
    "diagram": jev.Noul(
        "Is this an architecture diagram of the protocol (components, calls, "
        "value or state flows), rather than a logo, a badge, a screenshot or "
        "an illustration?"),
    "threatModel": jev.Noul(
        "Is this a threat model of the protocol: its actors, trust "
        "assumptions, attacker capabilities and what must not happen?"),
}

#: The readiness item each document question answers.
DOC_ITEMS = {"spec": "spec/whitepaper", "diagram": "architecture diagram",
             "threatModel": "threat model"}

_DOC_TEXT_SUFFIXES = (".md", ".markdown", ".rst", ".adoc", ".txt", ".html", ".tex")
_DOC_HEAD_CHARS = 2000
#: Documents asked about per intake. Past this the model is not asked and
#: the name checks stand.
_MAX_DOCS = 80


def _png_size(path: Path) -> str:
    try:
        with path.open("rb") as fh:
            head = fh.read(24)
    except OSError:
        return ""
    if head[:8] != b"\x89PNG\r\n\x1a\n" or len(head) < 24:
        return ""
    return f"{int.from_bytes(head[16:20], 'big')}x{int.from_bytes(head[20:24], 'big')}"


def _doc_candidates(repo: Path) -> list[Path]:
    """Documents the client wrote: text docs at the root or in a docs tree,
    and every image or diagram source outside vendored and build trees."""
    out: list[Path] = []
    for p in _walk_suffix(repo, *_DOC_TEXT_SUFFIXES, *_DIAGRAM_EXT):
        rel_parts = [x.lower() for x in p.relative_to(repo).parts[:-1]]
        if p.suffix in _DIAGRAM_EXT or not rel_parts or set(rel_parts) & _DOC_DIRS:
            out.append(p)
    return sorted(out)


def _image_context(repo: Path, image: Path, texts: list[Path]) -> str:
    """The markdown lines that embed *image*, its caption in effect."""
    lines: list[str] = []
    for md in texts:
        if md.suffix not in (".md", ".markdown"):
            continue
        for line in _read_text_safe(md).splitlines():
            if image.name in line:
                lines.append(line.strip()[:300])
    return "\n".join(lines[:5])


def doc_flags_from_states(states: dict[str, dict[str, str]]) -> dict[str, tuple[bool, int]]:
    """Per question: ``(any document is a confident yes, documents unsure)``.

    Pure. A flag is true only on a confident yes: an unsure answer keeps it
    false, because a false "present" suppresses a class-36 finding. (#3786)
    """
    out: dict[str, tuple[bool, int]] = {}
    for q in DOC_QUESTIONS:
        vals = [d.get(q, "unknown") for d in states.values()]
        out[q] = ("yes" in vals, sum(1 for v in vals if v == "unknown"))
    return out


def jev_doc_checks(repo: Path, scope: dict, output_dir: Path
                   ) -> dict[str, tuple[bool, dict, str]] | None:
    """Three Nouls per candidate document, in one request each. (#3786)"""
    docs = _doc_candidates(repo)
    if not docs or len(docs) > _MAX_DOCS:
        return None
    reqs = []
    for p in docs:
        rel = p.relative_to(repo).as_posix()
        if p.suffix in _DIAGRAM_EXT:
            state = {"path": rel, "kind": "image", "dimensions": _png_size(p),
                     "embeddedBy": _image_context(repo, p, docs)}
        else:
            state = {"path": rel, "kind": "document",
                     "head": _read_text_safe(p)[:_DOC_HEAD_CHARS]}
        reqs.append((state, DOC_QUESTIONS, f"p0_scoping/intake.json#readiness[{rel}]"))
    results = jev.Session(output_dir, "p0").ask_many(reqs)
    states: dict[str, dict[str, str]] = {}
    records: dict[str, dict[str, dict]] = {q: {} for q in DOC_QUESTIONS}
    for p, r in zip(docs, results, strict=True):
        if not r:
            continue
        rel = p.relative_to(repo).as_posix()
        states[rel] = {}
        for q in DOC_QUESTIONS:
            a = r.get(q)
            states[rel][q] = jev.noul_state(a)
            if a is not None:
                records[q][rel] = a.record(state=states[rel][q])
    if not states:
        return None
    heuristic = {"spec": _has_spec(repo), "diagram": _has_diagram(repo),
                 "threatModel": _has_threat_model(repo)}
    out: dict[str, tuple[bool, dict, str]] = {}
    for q, (flag, unsure) in doc_flags_from_states(states).items():
        suffix = ""
        if not flag and unsure:
            suffix = (f"the typed model was unsure about {unsure} document(s), "
                      f"so this stays unpassed; confirm by hand")
        out[DOC_ITEMS[q]] = (flag, {"heuristicValue": heuristic[q],
                                    "documents": records[q]}, suffix)
    return out


# Pre-fill (#3790). The questionnaire is the CLIENT's: a pre-filled value is
# marked so a reader can tell it from an answer, and a client answer replaces
# it (:func:`apply_client_answers`).

_TOKEN_CONTRACT_RE = re.compile(
    r"function\s+transfer\s*\(|function\s+_transfer\s*\(|\bERC20\b")


def _protocol_type_labels(output_dir: Path) -> tuple[list[str], dict] | None:
    """Row 0.7's answer, re-read through its decision id: every label whose
    probability clears the Choice bar. No new question is asked."""
    import json

    try:
        prof = json.loads((output_dir / "target-profile.json").read_text(errors="replace"))
    except (OSError, ValueError):
        return None
    rec = ((prof.get("jev") or {}).get("protocolType")
           if isinstance(prof, dict) else None)
    if not isinstance(rec, dict) or not rec.get("decisionId"):
        return None
    for d in jev.load_decisions(output_dir).get("decisions", []):
        if isinstance(d, dict) and d.get("id") == rec["decisionId"]:
            probs = d.get("probabilities") or {}
            labels = sorted((k for k, v in probs.items()
                             if k != "unknown" and float(v) >= jev.CHOICE_MIN_CONFIDENCE),
                            key=lambda k: -float(probs[k]))
            return labels, {"decisionId": rec["decisionId"], "primitive": "choice",
                            "answer": labels}
    return None


def _non_standard_tokens(repo: Path, scope: dict, output_dir: Path
                         ) -> tuple[str, dict] | None:
    from audit_core.jev_questions import NON_STANDARD_TOKEN, source_view

    reqs, rels = [], []
    for rel in _as_list(_as_dict(scope).get("inScope")):
        p = _safe_repo_path(repo, rel)
        if p is None or p.suffix != ".sol" or not p.is_file():
            continue
        if not _TOKEN_CONTRACT_RE.search(_read_text_safe(p)):
            continue
        view = source_view(repo, rel)
        if "skippedReason" in view:
            continue
        reqs.append((view, {"nonStandardToken": NON_STANDARD_TOKEN},
                     f"p0_scoping/intake.json#questionnaire.jev.nonStandardTokens[{rel}]"))
        rels.append(rel)
    if not reqs:
        return None
    states: dict[str, str] = {}
    records: dict[str, dict] = {}
    for rel, r in zip(rels, jev.Session(output_dir, "p0").ask_many(reqs), strict=True):
        a = r.get("nonStandardToken")
        if a is not None:
            states[rel] = jev.noul_state(a)
            records[rel] = a.record(state=states[rel])
    if not states or len(states) < len(rels):
        return None
    yes = sorted(k for k, v in states.items() if v == "yes")
    if yes:
        return ", ".join(yes), {"tokens": records}
    if all(v == "no" for v in states.values()):
        return "none", {"tokens": records}
    return None


def prefill_questionnaire(
    questionnaire: dict, repo: Path, scope: dict, output_dir: Path,
    doc_answers: dict[str, tuple[bool, dict, str]] | None,
) -> None:
    """Fill ``protocolTypes``, ``specAvailable`` and ``nonStandardTokens`` when
    blank, from answers already on record or one shared Noul. In place.

    Each pre-filled field gets ``questionnaire.jev.<field>`` with its decision
    id(s) and ``prefilled: true``. A field that is not blank is never touched,
    and an unsure answer leaves the field blank. (#3790)
    """
    marks: dict[str, dict] = {}
    if not questionnaire.get("protocolTypes"):
        got = _protocol_type_labels(output_dir)
        if got and got[0]:
            questionnaire["protocolTypes"] = got[0]
            marks["protocolTypes"] = {**got[1], "prefilled": True}
    if not questionnaire.get("specAvailable") and doc_answers:
        passed, record, _ = doc_answers.get("spec/whitepaper", (False, {}, ""))
        docs = record.get("documents") or {}
        states = [r.get("state") for r in docs.values() if isinstance(r, dict)]
        value = ("partial" if passed
                 else "none" if states and all(s == "no" for s in states) else "")
        if value:
            # A document exists or none does; whether it is complete is the
            # client's to say, so a present spec pre-fills as "partial".
            questionnaire["specAvailable"] = value
            marks["specAvailable"] = {"documents": docs, "prefilled": True}
    if not questionnaire.get("nonStandardTokens"):
        tokens = _non_standard_tokens(repo, scope, output_dir)
        if tokens:
            questionnaire["nonStandardTokens"] = tokens[0]
            marks["nonStandardTokens"] = {**tokens[1], "prefilled": True}
    if marks:
        questionnaire.setdefault("jev", {}).update(marks)


def apply_client_answers(questionnaire: dict, answers: dict) -> dict:
    """The questionnaire with the client's non-blank *answers* applied. Pure.

    A client answer always replaces a pre-fill and drops its ``prefilled``
    marker; a blank client value never erases anything. (#3790)
    """
    out = dict(questionnaire)
    marks = dict(out.get("jev") or {})
    for key, value in (answers or {}).items():
        if key == "jev" or value in ("", None, [], {}):
            continue
        out[key] = value
        marks.pop(key, None)
    if marks:
        out["jev"] = marks
    else:
        out.pop("jev", None)
    return out
