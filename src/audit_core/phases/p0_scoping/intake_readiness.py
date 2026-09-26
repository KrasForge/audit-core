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
    *,
    doc_answers: dict[str, dict] | None = None,
) -> DocumentationReadiness:
    """Score each readiness item and derive the gate + blocking gaps.

    *doc_answers* carries the 0.13 typed verdicts for the three document
    items (``{"spec" | "diagram" | "threatModel": {"passed", "jev"}}``); an
    item it does not name is scored by its name / prose heuristic. (#3786)
    """
    doc_answers = doc_answers or {}

    def _doc(key: str, heuristic) -> bool:
        hit = doc_answers.get(key)
        return bool(hit["passed"]) if hit is not None else heuristic(repo)
    scope = _as_dict(scope)
    fp = _as_str(_as_dict(scope.get("target")).get("framework")).strip().lower()
    threshold = _COMPLEX_INSCOPE_THRESHOLD_BY_FRAMEWORK.get(
        fp, _COMPLEX_INSCOPE_THRESHOLD)
    complex_system = len(_as_list(scope.get("inScope"))) > threshold

    natspec = _natspec_coverage(repo, scope)
    signed = bool(_as_dict(terms).get("signedBeforeTechnicalWork", False))
    roe_passed, roe_blocking, roe_detail = _roe_gate_state(terms)

    checks: list[tuple[str, bool, bool, str]] = [
        ("spec/whitepaper", _doc("spec", _has_spec), complex_system,
         "spec-drift review needs a spec to drift from"),
        ("architecture diagram", _doc("diagram", _has_diagram), False,
         "or small enough to map in 0.6"),
        ("threat model", _doc("threatModel", _has_threat_model), False,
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
    doc_keys = {"spec/whitepaper": "spec", "architecture diagram": "diagram",
                "threat model": "threatModel"}
    for name, passed, blocks, detail in checks:
        items.append(ReadinessItem(
            item=name, passed=passed, blocking=blocks, detail=detail))
        hit = doc_answers.get(doc_keys.get(name, ""))
        if hit is not None and hit.get("jev"):
            items[-1].jev["passed"] = hit["jev"]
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
    # 0.13 / 0.14: typed document verdicts for the readiness gate, and three
    # questionnaire pre-fills for the client to confirm. Off without
    # TYPESAFE_API_KEY, so the scaffold and the gate are what they always
    # were. (#3786, #3790)
    from audit_core.phases.p0_scoping import jev_p0

    doc_answers: dict[str, dict] | None = None
    jev_limits: list[str] = []
    with jev_p0.session(output_dir) as js:
        if js.enabled:
            doc_answers, jev_limits, doc_decisions = _jev_readiness_docs(js, repo)
            _jev_prefill(js, repo, _as_dict(scope), intake.questionnaire,
                         doc_decisions, output_dir)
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
    if jev_limits:
        intake.notes = "; ".join(filter(None, [intake.notes, *jev_limits]))
    return intake


# ── typed-model (Jev) consumers, rows 0.13 and 0.14 (#3712) ─────────────────

_INTAKE = "p0_scoping/intake.json"
#: Documents and images per readiness scan. The candidates a name matches
#: come first, so the cap drops the least likely ones.
_READINESS_DOC_CAP = 60
_READINESS_IMAGE_CAP = 30
#: Characters of a document the 0.13 state carries.
_READINESS_DOC_CHARS = 2_000
_DOC_FLAGS = {"spec": "isSpec", "diagram": "isDiagram", "threatModel": "isThreatModel"}


def _doc_head(path: Path) -> str:
    if path.suffix.lower() == ".pdf":
        from audit_core.phases.p0_scoping.prior_audits import extract_report_text

        return extract_report_text(path)[:_READINESS_DOC_CHARS]
    if path.suffix.lower() in (".docx",):
        return ""
    return _read_text_safe(path)[:_READINESS_DOC_CHARS]


def _image_context(repo: Path, img: Path, mds: list[Path]) -> str:
    """The markdown around the first place the image is embedded, if any."""
    for md in mds:
        text = _read_text_safe(md)
        i = text.find(img.name)
        if i != -1:
            return text[max(0, i - 300):i + 300]
    return ""


def readiness_doc_candidates(repo: Path) -> tuple[list[Path], list[Path]]:
    """``(documents, images)`` the 0.13 questions are asked about, capped."""
    def named(p: Path) -> bool:
        return bool(_SPEC_DOC_NAME_RE.search(p.stem) or _THREAT_MODEL_NAME_RE.search(p.name)
                    or _DIAGRAM_NAME_RE.search(p.stem))

    docs = sorted(_walk_suffix(repo, *_SPEC_DOC_SUFFIXES),
                  key=lambda p: (not named(p), len(p.relative_to(repo).parts), str(p)))
    imgs = sorted(_walk_suffix(repo, *_DIAGRAM_EXT),
                  key=lambda p: (_BRANDING_NAME_RE.search(p.stem) is not None,
                                 not named(p), str(p)))
    return docs[:_READINESS_DOC_CAP], imgs[:_READINESS_IMAGE_CAP]


def apply_readiness_doc_answers(heuristic: dict[str, bool],
                                answers: dict[str, dict[str, object]]
                                ) -> tuple[dict[str, dict], list[str]]:
    """``(doc_answers for compute_readiness, limitations)``. Pure.

    *answers* maps a document path to ``{"isSpec" | "isDiagram" |
    "isThreatModel": Noul}``. A flag is present when any document clears
    ``READINESS_DOC_TAU``. Anything less keeps it FALSE, because these gates
    feed the class-36 process-defect rows and a false "present" suppresses a
    finding: a logo read as a diagram (#2862), a vendored spec dir passed the
    gate (#2632). A flag some document left in the unknown band is recorded
    as a limitation. The name / prose verdict is kept as ``heuristicValue``.
    """
    from audit_core.phases.p0_scoping import jev_p0

    out: dict[str, dict] = {}
    limits: list[str] = []
    for flag, qname in _DOC_FLAGS.items():
        docs: dict[str, dict] = {}
        verdicts = []
        for path in sorted(answers):
            ans = answers[path].get(qname)
            if ans is None:
                continue
            v = jev_p0.band(ans.probability, jev_p0.READINESS_DOC_TAU, jev_p0.READINESS_DOC_LOW)
            verdicts.append(v)
            if v != "no":
                docs[path] = jev_p0.stamp(ans, value=v)
        if not verdicts:
            continue
        passed = "yes" in verdicts
        out[flag] = {"passed": passed, "jev": {
            "heuristicValue": heuristic[flag], "value": passed, "documents": docs}}
        if not passed and "unknown" in verdicts:
            limits.append(
                f"readiness {flag}: no document was confidently a {flag}, and "
                f"{verdicts.count('unknown')} could not be classified, so the item is "
                f"not passed")
    return out, limits


def _jev_readiness_docs(js, repo: Path) -> tuple[dict[str, dict], list[str], dict]:
    """0.13 shell: three Nouls per document (the diagram one per image)."""
    from audit_core.phases.p0_scoping import jev_p0

    docs, imgs = readiness_doc_candidates(repo)
    mds = list(_walk_suffix(repo, ".md"))[:200]
    items, paths = [], []
    for d in docs:
        rel = d.relative_to(repo).as_posix()
        items.append(({"path": rel, "head": _doc_head(d)},
                      {"isSpec": jev_p0.IS_SPEC, "isDiagram": jev_p0.IS_DIAGRAM,
                       "isThreatModel": jev_p0.IS_THREAT_MODEL}))
        paths.append(rel)
    for img in imgs:
        rel = img.relative_to(repo).as_posix()
        try:
            size = img.stat().st_size
        except OSError:
            size = 0
        items.append(({"path": rel, "image": True, "bytes": size,
                       "embeddedIn": _image_context(repo, img, mds)},
                      {"isDiagram": jev_p0.IS_DIAGRAM}))
        paths.append(rel)
    item_consumers = {"isSpec": "spec/whitepaper", "isDiagram": "architecture diagram",
                      "isThreatModel": "threat model"}
    results = js.ask_many(items, consumers=[
        {q: f"{_INTAKE}#documentationReadiness.items[{item}].passed"
         for q, item in item_consumers.items()} for _ in paths])
    answers = {path: dict(res.answers or {}) for path, res in zip(paths, results, strict=True)
               if res.ok}
    heuristic = {"spec": _has_spec(repo), "diagram": _has_diagram(repo),
                 "threatModel": _has_threat_model(repo)}
    out, limits = apply_readiness_doc_answers(heuristic, answers)
    return out, limits, answers


# 0.14 ───────────────────────────────────────────────────────────────────────

_PREFILL_FIELDS = ("protocolTypes", "specAvailable", "nonStandardTokens")


def _blank(v: object) -> bool:
    return v in (None, "", [], {})


def apply_client_answers(questionnaire: dict, client: dict) -> dict:
    """*questionnaire* with every non-blank *client* answer applied. Pure.

    A client answer always wins over a model pre-fill, and the pre-fill marker
    for that field is dropped, so the intake reader never mistakes a client
    answer for a model one. A blank client answer leaves the pre-fill as it
    was. (#3790)
    """
    out = dict(questionnaire)
    marks = dict(out.get("jev") or {})
    for key, value in (client or {}).items():
        if key == "jev" or _blank(value):
            continue
        out[key] = value
        marks.pop(key, None)
    if marks:
        out["jev"] = marks
    else:
        out.pop("jev", None)
    return out


def _prior_client_answers(output_dir: Path | None) -> dict:
    """Questionnaire answers already in intake.json that no model pre-filled."""
    if output_dir is None:
        return {}
    import json

    try:
        data = json.loads((output_dir / "intake.json").read_text(
            encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return {}
    q = _as_dict(_as_dict(data).get("questionnaire"))
    marks = _as_dict(q.get("jev"))
    return {k: q[k] for k in _PREFILL_FIELDS
            if not _blank(q.get(k)) and not _as_dict(marks.get(k)).get("prefilled")}


def prefill_protocol_types(record: dict | None) -> tuple[list[str], dict]:
    """The 0.7 labels whose probability clears ``PROTOCOL_PREFILL_TAU``. Pure."""
    from audit_core.phases.p0_scoping import jev_p0

    if not record:
        return [], {}
    probs = record.get("probabilities") or {}
    labels = sorted((lb for lb, p in probs.items()
                     if lb not in ("other", "unknown")
                     and isinstance(p, (int, float)) and p >= jev_p0.PROTOCOL_PREFILL_TAU),
                    key=lambda lb: (-probs[lb], lb))
    return labels, {"prefilled": True, "jevDecisionId": record.get("id", ""),
                    "probabilities": {lb: probs[lb] for lb in labels}}


def prefill_spec_available(answers: dict[str, dict[str, object]]) -> tuple[str, dict]:
    """``partial`` when a document is confidently a spec, ``none`` when none is.

    ``partial`` rather than ``full``: that a document IS a specification says
    nothing about how complete it is, and the client confirms either way.
    Pure.
    """
    from audit_core.phases.p0_scoping import jev_p0

    best = None
    verdicts = []
    for path in sorted(answers):
        ans = answers[path].get("isSpec")
        if ans is None:
            continue
        verdicts.append(jev_p0.band(ans.probability, jev_p0.READINESS_DOC_TAU,
                                    jev_p0.READINESS_DOC_LOW))
        if best is None or ans.probability > best.probability:
            best = ans
    if best is None:
        return "", {}
    if "yes" in verdicts:
        value = "partial"
    elif all(v == "no" for v in verdicts):
        value = "none"
    else:
        return "", {}
    return value, {"prefilled": True, **best.provenance()}


def _token_contracts(repo: Path, scope: dict) -> list[str]:
    decl = re.compile(r"function\s+transfer\s*\(")
    bal = re.compile(r"function\s+balanceOf\s*\(")
    out = []
    for rel in _as_list(scope.get("inScope")):
        p = _safe_repo_path(repo, rel)
        if p is None or p.suffix != ".sol":
            continue
        text = _read_text_safe(p)
        if decl.search(text) and bal.search(text):
            out.append(rel)
    return sorted(out)


def prefill_non_standard_tokens(answers: dict[str, object]) -> tuple[str, dict]:
    """The token files that confidently deviate from ERC-20, or ``none``. Pure."""
    from audit_core.phases.p0_scoping import jev_p0

    if not answers:
        return "", {}
    verdicts = {rel: jev_p0.band(a.probability, jev_p0.NON_STANDARD_TOKEN_TAU,
                                 jev_p0.NON_STANDARD_TOKEN_LOW)
                for rel, a in answers.items()}
    yes = sorted(rel for rel, v in verdicts.items() if v == "yes")
    if yes:
        value = ", ".join(yes)
    elif all(v == "no" for v in verdicts.values()):
        value = "none"
    else:
        return "", {}
    return value, {"prefilled": True, "tokens": {
        rel: answers[rel].provenance() for rel in sorted(answers)}}


def _jev_prefill(js, repo: Path, scope: dict, questionnaire: dict,
                 doc_answers: dict, output_dir: Path | None) -> None:
    """0.14 shell: wire the 0.7 / 0.13 answers and one token Noul per token."""
    from audit_core.jev_state import file_state
    from audit_core.phases.p0_scoping import jev_p0

    client = _prior_client_answers(output_dir)
    marks: dict[str, dict] = {}
    root = jev_p0.root_of(output_dir)

    # protocolTypes: the 0.7 distribution, read off its decision record.
    if "protocolTypes" not in client and output_dir is not None:
        try:
            import json

            prof = json.loads((output_dir / "target-profile.json").read_text(
                encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            prof = {}
        did = _as_str(_as_dict(_as_dict(_as_dict(prof).get("jev")).get("protocolType"))
                      .get("jevDecisionId"))
        labels, mark = prefill_protocol_types(jev_p0.decision_record(root, did) if did else None)
        if labels:
            questionnaire["protocolTypes"] = labels
            marks["protocolTypes"] = mark
            jev_p0.add_consumer(root, did, f"{_INTAKE}#questionnaire.protocolTypes")

    # specAvailable: the 0.13 "is this a specification?" answers.
    if "specAvailable" not in client:
        value, mark = prefill_spec_available(doc_answers)
        if value:
            questionnaire["specAvailable"] = value
            marks["specAvailable"] = mark
            jev_p0.add_consumer(root, mark["jevDecisionId"],
                                f"{_INTAKE}#questionnaire.specAvailable")

    # nonStandardTokens: one Noul per in-scope token contract.
    if "nonStandardTokens" not in client:
        rels, items = [], []
        for rel in _token_contracts(repo, scope):
            st = file_state(repo, rel)
            if "skippedReason" in st:
                continue
            items.append((st, {"nonStandard": jev_p0.NON_STANDARD_TOKEN}))
            rels.append(rel)
        results = js.ask_many(items, consumers=[
            f"{_INTAKE}#questionnaire.nonStandardTokens" for _ in rels])
        answers = {rel: res.get("nonStandard") for rel, res in zip(rels, results, strict=True)
                   if res.get("nonStandard") is not None}
        value, mark = prefill_non_standard_tokens(answers)
        if value:
            questionnaire["nonStandardTokens"] = value
            marks["nonStandardTokens"] = mark

    for key, value in client.items():
        questionnaire[key] = value
    if marks:
        questionnaire["jev"] = marks
