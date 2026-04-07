"""
Phase 1.6 — Documentation & Ecosystem Recon

Gathers contextual intelligence: previous audits, related exploits,
spec-drift sources, git history → recon.json
"""

from __future__ import annotations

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


def _git_contributor_count(repo: Path) -> int:
    """Count unique contributors via ``git shortlog -sn``."""
    result = run(
        ["git", "shortlog", "-sn", "--no-merges", "--", "."],
        cwd=repo,
        timeout=30,
    )
    if result.returncode != 0 or not result.stdout:
        return 0
    return len([
        line for line in result.stdout.strip().splitlines() if line.strip()
    ])


_TODO_PATTERN = re.compile(
    r"(TODO|FIXME|HACK|XXX|BUG|TEMP|WORKAROUND)\b", re.IGNORECASE,
)


def _scan_todo_fixme_hack(repo: Path) -> list[str]:
    """Scan source files for TODO/FIXME/HACK/XXX markers."""
    hits: list[str] = []
    source_dirs = ["src", "contracts", "solidity", "protocol"]
    for d in source_dirs:
        src = repo / d
        if not src.is_dir():
            continue
        for sol in src.rglob("*.sol"):
            try:
                text = sol.read_text(errors="replace")
            except OSError:
                continue
            for i, line in enumerate(text.splitlines(), 1):
                m = _TODO_PATTERN.search(line)
                if m:
                    try:
                        rel = str(sol.relative_to(repo))
                    except ValueError:
                        rel = sol.name
                    hits.append(f"{rel}:{i}: {line.strip()}")
        break  # only process first found source dir
    return hits


# ── git-cliff ──────────────────────────────────────────────────────────────


def _run_git_cliff(repo: Path, output_dir: Path | None) -> str:
    """Run ``git-cliff`` to generate a structured changelog."""
    if not which("git-cliff"):
        _log("git-cliff not found — skipping")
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

    # ── git history ─────────────────────────────────────────────────────
    has_git = (repo / ".git").is_dir()
    if has_git:
        recent = _git_recent_changes(repo)
        contrib_count = _git_contributor_count(repo)
        todos = _scan_todo_fixme_hack(repo)

        recon.gitHistory = GitHistory(
            recentChanges=recent,
            contributorCount=contrib_count,
            todoFixmeHack=todos,
        )

        save_raw(output_dir, "git-recent-changes", "\n".join(recent))
        save_raw(output_dir, "git-contributors", f"count: {contrib_count}")
        save_raw(output_dir, "todo-fixme-hack", "\n".join(todos))

        _log(
            f"git: {len(recent)} recent changes, "
            f"{contrib_count} contributors, "
            f"{len(todos)} TODO/FIXME/HACK markers"
        )

        # git-cliff
        if not skip_tools:
            _run_git_cliff(repo, output_dir)
    else:
        _log("no .git directory — skipping git analysis")

    # ── spec-drift sources ──────────────────────────────────────────────
    recon.specDriftSources = _detect_spec_drift_sources(repo)
    _log(
        f"spec-drift: readme={recon.specDriftSources.readme or '(none)'}, "
        f"whitepaper={recon.specDriftSources.whitepaper or '(none)'}"
    )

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

    _log("done")
    return recon
