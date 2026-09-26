"""
Phase 1.6 — Documentation & Ecosystem Recon

Gathers contextual intelligence: previous audits, related exploits,
spec-drift sources, git history → recon.json
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from audit_core.models import GitHistory, Recon, SpecDriftSources
from audit_core.runner import log, run, save_raw, which

PHASE = "1.6"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── git history analysis ──────────────────────────────────────────────────


def _git_recent_changes(repo: Path, months: int = 3) -> list[str]:
    """Get recent commit subjects from the last *months* months."""
    result = run(
        ["git", "log", "--oneline", f"--since={months} months ago", "--", "."],
        cwd=repo,
        timeout=30,
    )
    if result.returncode != 0 or not result.stdout:
        return []
    return [
        line.strip() for line in result.stdout.strip().splitlines()
        if line.strip()
    ]


def _has_git_history(repo: Path) -> bool:
    """Whether git history is readable for *repo*.

    ``.git`` is a **file** holding ``gitdir: …`` in a worktree checkout or a
    submodule — both standard ways to pin the audited commit — so testing
    ``is_dir()`` dropped recent changes, contributors and the changelog for a
    target whose history was perfectly readable, and logged it as a source
    snapshot. Accept either shape, and otherwise ask git itself; a git that is
    absent or refuses returns non-zero and we degrade as before. (#3039)
    """
    if (repo / ".git").exists():
        return True
    result = run(["git", "rev-parse", "--is-inside-work-tree"], cwd=repo, timeout=30)
    return result.returncode == 0 and (result.stdout or "").strip() == "true"


def _git_contributor_count(repo: Path) -> int:
    """Count unique contributors via ``git log --format=%ae``."""
    result = run(
        ["git", "log", "--format=%ae", "--no-merges"],
        cwd=repo,
        timeout=30,
    )
    if result.returncode != 0 or not result.stdout:
        return 0
    return len({
        line.strip() for line in result.stdout.strip().splitlines() if line.strip()
    })


# Both word boundaries are anchored. With only the trailing ``\b`` any
# identifier *ending* in a marker word matched, so ``emit Debug(x);``,
# ``bool public debug;`` and ``function whack()`` were all reported as
# developer-flagged concerns — inventing markers that don't exist and burying
# the real TODO/FIXME a reviewer has to act on. (#3027)
_TODO_PATTERN = re.compile(
    r"\b(TODO|FIXME|HACK|XXX|BUG|TEMP|WORKAROUND|UNSAFE|DANGER)\b", re.IGNORECASE,
)

#: Source extensions the marker scan reads — Solidity plus the brace-based
#: ecosystem packs, mirroring what ``skeleton`` walks.
_MARKER_SUFFIXES = (
    ".sol", ".rs", ".cairo", ".move", ".sw", ".ak", ".tact", ".fc", ".func",
)

#: Directories that never hold in-scope source: vendored dependencies, build
#: output, git internals.
_SKIP_DIRS = {
    "node_modules", "lib", "out", "artifacts", "cache", "coverage",
    "typechain", "typechain-types", "broadcast", "target", ".git",
}

#: Path components that hold scaffolding rather than the audited system — a
#: TODO in a mock or a deploy script is not a concern about the target.
_SKIP_HINTS = ("/test/", "/tests/", "/script/", "/scripts/", "/mock/", "/mocks/")


def _is_source_path(rel: Path) -> bool:
    """Whether *rel* (repo-relative) is in-scope source for the marker scan."""
    if {p.lower() for p in rel.parts} & _SKIP_DIRS:
        return False
    posix = "/" + rel.as_posix().lstrip("/").lower() + "/"
    return not any(h in posix for h in _SKIP_HINTS)


def _scan_markers(repo: Path, suffixes: tuple[str, ...]) -> list[str]:
    """Scan every in-scope *suffixes* file under *repo* for TODO/FIXME/HACK.

    Probing four hard-coded top-level directory names and stopping at the first
    one that held *any* matching file meant a monorepo (contracts under
    ``packages/core/contracts/``) reported no markers at all, and a ``src/test/``
    tree shadowed the real contracts under ``contracts/`` — test scaffolding's
    TODOs surfaced as target concerns while the target's own never were. Walk
    the tree once instead (as ``skeleton`` does), pruning vendored deps and
    build output in place, and drop test/mock/script paths. (#3031)
    """
    candidates: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in dirnames if d.lower() not in _SKIP_DIRS]
        for name in filenames:
            if Path(name).suffix.lower() in suffixes:
                candidates.append(Path(dirpath) / name)

    hits: list[str] = []
    for path in sorted(candidates):
        try:
            rel = path.relative_to(repo)
        except ValueError:
            continue
        if not _is_source_path(rel):
            continue
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            if _TODO_PATTERN.search(line):
                hits.append(f"{rel.as_posix()}:{i}: {line.strip()}")
    return hits


def _scan_todo_fixme_hack(repo: Path) -> list[str]:
    """Scan Solidity source files for TODO/FIXME/HACK/XXX markers."""
    return _scan_markers(repo, (".sol",))


# ── git-cliff ──────────────────────────────────────────────────────────────


def _run_git_cliff(repo: Path, output_dir: Path | None) -> str:
    """Run ``git-cliff`` to generate a structured changelog."""
    if not which("git-cliff"):
        _log("git-cliff not found, skipping")
        return ""
    _log("git-cliff --latest")
    result = run(["git-cliff", "--latest"], cwd=repo, timeout=60)
    raw = result.stdout or ""
    save_raw(output_dir, "git-cliff", raw)
    return raw


# ── spec-drift heuristics ─────────────────────────────────────────────────


def _detect_spec_drift_sources(repo: Path) -> SpecDriftSources:
    """Detect presence of documentation and spec sources."""
    sds = SpecDriftSources()

    readme_candidates = ["README.md", "README.rst", "README.txt", "README"]
    for r in readme_candidates:
        if (repo / r).exists():
            sds.readme = r
            break

    doc_candidates = [
        "docs/whitepaper.pdf", "docs/whitepaper.md",
        "whitepaper.pdf", "whitepaper.md",
        "spec.md", "docs/spec.md", "SPECIFICATION.md",
    ]
    for d in doc_candidates:
        if (repo / d).exists():
            sds.whitepaper = d
            break

    frontend_candidates = [
        "frontend", "app", "ui", "web", "client",
    ]
    for f in frontend_candidates:
        if (repo / f).is_dir():
            sds.frontend = f
            break

    test_dirs = ["test", "tests", "t", "spec"]
    for t in test_dirs:
        if (repo / t).is_dir():
            sds.testAssumptions = t
            break

    deploy_candidates = [
        "deploy", "deployments", "script", "scripts",
    ]
    for d in deploy_candidates:
        if (repo / d).is_dir():
            sds.deployedConfig = d
            break

    return sds


# ── Rust source helpers ────────────────────────────────────────────────────


def _scan_todo_fixme_hack_rs(repo: Path) -> list[str]:
    """Scan Rust source files for TODO/FIXME/HACK/XXX markers.

    Kept as the Rust-only entry point for callers that want just that language;
    the orchestrator scans every supported extension in one pass. (#3035)
    """
    return _scan_markers(repo, (".rs",))


#: Appended to a document clipped at the collection budget, so a consumer can
#: tell "the spec was read and clipped" from "the target ships no spec".
_TRUNCATION_MARKER = "\n\n… [truncated at the documentation collection budget]"


def _clip(text: str, budget: int) -> str:
    """Clip *text* to *budget* chars, marking the clip.

    A document bigger than the whole budget used to be dropped entirely, so a
    70k-char README that inlines the protocol spec produced an *empty*
    collected-docs — indistinguishable from a target with no documentation at
    all, and the downstream spec-drift work then ran against no specification.
    Keep the leading *budget* chars and say the tail was cut. (#3034)
    """
    if len(text) <= budget:
        return text
    return text[: max(budget - len(_TRUNCATION_MARKER), 0)] + _TRUNCATION_MARKER


#: Directories that hold a protocol's written specification.
_DOC_DIRS = ("docs", "doc", "spec", "specs", "specification")
#: How far above *repo* to look for them. A Solidity tree is routinely a
#: sub-project (``<repo>/solidity``) with the design docs at the parent level.
_DOC_ANCESTRY = 2


def doc_roots(repo: Path) -> list[Path]:
    """Directories to search for protocol documentation, nearest first.

    ``repo`` alone is not enough. The audited tree is often a sub-project — the
    Solidity half of a multi-language monorepo — and the design documents sit at
    the parent level. Rooted only at ``repo``, the policy reconstruction read no
    documents at all and reported "no policy-bearing NatSpec, docs, or
    requirement comments found" for a target carrying `spec/`, `docs/design/`
    and a contract-explanation write-up one directory up. Phase 4's
    spec-conformance lane then had nothing to diff the implementation against,
    which is the lane that catches wrong-policy bugs. (#3313)

    Ancestors are included only when they look like a project root (they carry a
    doc directory or a README), so this never wanders into an unrelated parent.
    """
    roots = [repo]
    current = repo
    for _ in range(_DOC_ANCESTRY):
        parent = current.parent
        if parent == current:
            break
        looks_like_root = (
            any((parent / d).is_dir() for d in _DOC_DIRS)
            or any((parent / r).is_file()
                   for r in ("README.md", "readme.md", "README"))
        )
        if looks_like_root:
            roots.append(parent)
        current = parent
        # A git worktree boundary is the outermost project root.
        if (parent / ".git").exists():
            break
    return roots


#: Spec-bearing documents that sit **at** a root rather than under a doc
#: directory. Matched case-insensitively against the file stem, so `README.md`,
#: `readme.md` and `CONTEST-README.md` all qualify. (#3409)
_ROOT_DOC_STEMS = (
    "readme", "spec", "specification", "architecture", "design",
    "whitepaper", "litepaper", "protocol", "overview", "contest",
)


def _is_root_doc(path: Path) -> bool:
    stem = path.stem.lower()
    return any(word in stem for word in _ROOT_DOC_STEMS)


def _doc_files(repo: Path) -> list[Path]:
    """Every markdown document under a doc directory of *repo* or its roots.

    Includes the spec-bearing documents that sit **at** a root. Only
    ``<root>/<doc dir>/**/*.md`` used to be collected, so a `README.md` at a root
    was invisible — while `doc_roots` was using the presence of a README as the
    signal that a directory *is* a project root. The code used the README to
    decide where to look and then declined to read it.

    On a contest snapshot that is the whole specification: the target's
    `code/README.md` carried the protocol description, the fee model, the auction
    mechanics and the sponsor's declared areas of concern, NatSpec coverage was
    none, and `expected_policies` reconstructed 0 policies from "Searched 0
    document(s)" — leaving Phase 4's spec-conformance lane, the lane whose whole
    job is diffing implementation against intended policy, with nothing to diff
    against. (#3409)
    """
    out: list[Path] = []
    seen: set[Path] = set()

    def _take(path: Path) -> None:
        resolved = path.resolve()
        if resolved in seen or not path.is_file():
            return
        seen.add(resolved)
        out.append(path)

    for root in doc_roots(repo):
        for path in sorted(root.glob("*.md")):
            if _is_root_doc(path):
                _take(path)
        for d in _DOC_DIRS:
            base = root / d
            if not base.is_dir():
                continue
            for path in sorted(base.rglob("*.md")):
                _take(path)
    return out


def doc_search_description(repo: Path) -> str:
    """What the document search actually looked for, in one line.

    "Searched 0 documents" is honest but reads as a property of the *target*
    ("this repo has no docs") when it is a property of the *search*. Naming the
    roots and the filename shapes makes the claim falsifiable, which is what
    invites the correction. (#3409)
    """
    roots = ", ".join(str(p) for p in doc_roots(repo)) or str(repo)
    return (
        f"searched {', '.join(f'{d}/' for d in _DOC_DIRS)} recursively, plus "
        f"root *.md whose name contains {', '.join(_ROOT_DOC_STEMS)}, "
        f"under: {roots}"
    )


def _collect_docs(repo: Path, sds: SpecDriftSources, *, max_chars: int = 60_000) -> str:
    """Concatenate documentation content for the LLM prompt.

    README and whitepaper first, then every markdown file under a documentation
    directory of *repo* or its project root, so a spec that lives one level up
    from the audited sub-project is still read. (#3313)
    """
    # README first, then the whitepaper — and only a text-based one, a .pdf has
    # no readable text here.
    candidates: list[Path] = []
    if sds.readme:
        candidates.append(repo / sds.readme)
    if sds.whitepaper and sds.whitepaper.endswith(".md"):
        candidates.append(repo / sds.whitepaper)
    already = {p.resolve() for p in candidates if p.exists()}
    candidates += [p for p in _doc_files(repo) if p.resolve() not in already]

    parts: list[str] = []
    total = 0
    for path in candidates:
        if not path.exists():
            continue
        try:
            rel: str = str(path.relative_to(repo))
        except ValueError:
            rel = str(path)
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        header = f"## {rel}\n\n"
        budget = max_chars - total - len(header)
        # Too little room left to say anything the marker wouldn't swallow:
        # drop this document rather than overshoot the budget.
        if budget <= len(_TRUNCATION_MARKER):
            continue
        body = _clip(text, budget)
        parts.append(header + body)
        total += len(header) + len(body)

    return "\n\n".join(parts)


# ── orchestrator ────────────────────────────────────────────────────────────


def run_doc_recon(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> Recon:
    """Phase 1.6 — Documentation & Ecosystem Recon → Recon."""
    _log("starting documentation & ecosystem recon")

    recon = Recon()

    # ── source markers (TODO/FIXME/HACK) ────────────────────────────────
    # Independent of git presence: a target delivered as a source snapshot
    # (no .git) must still surface developer-flagged concerns. (#953)
    # Every supported source language is scanned in one pass. Routing on the
    # framework string ran the Rust scanner only for Soroban — and
    # ``detect_framework`` never returns anything else Rust-shaped — so an
    # Anchor / CosmWasm / ink! / Stylus (or Cairo / Move) target reported zero
    # markers with its sources sitting right there. (#3035)
    todos = _scan_markers(repo, _MARKER_SUFFIXES)
    save_raw(output_dir, "todo-fixme-hack", "\n".join(todos))

    # ── git history ─────────────────────────────────────────────────────
    has_git = _has_git_history(repo)
    recent: list[str] = []
    contrib_count = 0
    changelog = ""
    if has_git:
        recent = _git_recent_changes(repo)
        contrib_count = _git_contributor_count(repo)

        save_raw(output_dir, "git-recent-changes", "\n".join(recent))
        save_raw(output_dir, "git-contributors", f"count: {contrib_count}")

        _log(
            f"git: {len(recent)} recent changes, "
            f"{contrib_count} contributors, "
            f"{len(todos)} TODO/FIXME/HACK markers"
        )

        # git-cliff (persisted to raw/git-cliff.txt inside; keep the return so
        # the changelog can be surfaced to recon.json consumers below)
        if not skip_tools:
            changelog = _run_git_cliff(repo, output_dir)
    else:
        _log(
            f"not a git work tree, skipping git history "
            f"({len(todos)} TODO/FIXME/HACK markers still scanned)"
        )

    recon.gitHistory = GitHistory(
        recentChanges=recent,
        contributorCount=contrib_count,
        todoFixmeHack=todos,
    )

    # ── spec-drift sources ──────────────────────────────────────────────
    recon.specDriftSources = _detect_spec_drift_sources(repo)
    _log(
        f"spec-drift: readme={recon.specDriftSources.readme or '(none)'}, "
        f"whitepaper={recon.specDriftSources.whitepaper or '(none)'}"
    )

    # ── collected docs (README/whitepaper) for downstream spec-drift ────
    # Concatenated documentation context, persisted to raw/collected-docs.txt
    # so later phases (and the LLM reasoning layer) have the spec text on hand.
    docs = _collect_docs(repo, recon.specDriftSources)
    save_raw(output_dir, "collected-docs", docs)

    # ── recon summary → notes ────────────────────────────────────────────
    # Surface the collected-docs and changelog *availability* into recon.json
    # for its consumers; the full payloads live under raw/ (kept out of the
    # artefact to avoid bloating it).
    summary_parts: list[str] = []
    if docs:
        note = f"collected {len(docs)} chars of docs (raw/collected-docs.txt)"
        # A clipped doc is still a doc: say so, so a consumer never reads the
        # budget-limited excerpt as the complete specification. (#3034)
        if _TRUNCATION_MARKER in docs:
            note += " (clipped at the collection budget)"
        summary_parts.append(note)
    if changelog:
        summary_parts.append(
            f"changelog: {len(changelog.splitlines())} lines (raw/git-cliff.txt)"
        )
    if summary_parts:
        recon.notes = "; ".join(summary_parts)

    # ── bounty program heuristic ────────────────────────────────────────
    bounty_indicators = [
        "SECURITY.md", "bug-bounty.md", ".immunefi",
    ]
    for bi in bounty_indicators:
        if (repo / bi).exists():
            recon.activeBountyProgram = True
            _log(f"bounty indicator: {bi}")
            break

    # ── carry forward previous audit info from scope.json ───────────────
    prev_audits = scope.get("previousAudits", [])
    if prev_audits and isinstance(prev_audits, list):
        from audit_core.models import PreviousAudit
        for pa in prev_audits:
            if isinstance(pa, dict):
                recon.previousAudits.append(PreviousAudit(
                    auditor=pa.get("auditor", ""),
                    date=pa.get("date", ""),
                    url=pa.get("url", ""),
                    keyFindings=pa.get("keyFindings", []),
                    outOfScopeThenNowInScope=pa.get(
                        "outOfScopeThenNowInScope", []
                    ),
                    missedCategories=pa.get("missedCategories", []),
                ))
        _log(f"previous audits: {len(recon.previousAudits)}")

    # ── spec drift per (documented claim, function), row 1.12 ───────────
    # Only when the model is available and p2 has already written the policy
    # sentences; a keyless run leaves `specDrift` empty, as before. (#3863)
    from audit_core.phases.p1_fingerprinting import jev_p1

    js = jev_p1.session(output_dir)
    if js.enabled:
        from audit_core.phases.p1_fingerprinting import doc_recon_jev

        policies = doc_recon_jev.load_policies(jev_p1.audit_root(output_dir))
        if policies:
            recon = doc_recon_jev.apply_jev(js, repo, scope, recon, policies)
            _log(f"spec drift: {len(recon.specDrift)} claim(s) checked")
        js.flush()

    _log("done")
    return recon
