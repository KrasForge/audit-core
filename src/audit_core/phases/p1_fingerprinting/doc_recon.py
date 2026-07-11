"""
Phase 1.6 — Documentation & Ecosystem Recon

Gathers contextual intelligence: previous audits, related exploits,
spec-drift sources, git history → recon.json
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.models import GitHistory, Recon, SpecDriftItem, SpecDriftSources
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


_TODO_PATTERN = re.compile(
    r"(TODO|FIXME|HACK|XXX|BUG|TEMP|WORKAROUND|UNSAFE|DANGER)\b", re.IGNORECASE,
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


# ── LLM-assisted spec-drift detection ─────────────────────────────────────

_SOURCE_DIRS = ("src", "contracts", "solidity", "protocol")

_SPEC_DRIFT_LLM_SYSTEM = """\
You are a smart-contract security auditor performing spec-drift analysis.

Given a project's documentation (README, whitepaper, NatSpec comments) and \
Solidity source code, identify discrepancies where the documentation claims \
one behavior but the code implements something different.

Return a JSON object:
{
  "specDrift": [
    {
      "docSource": "README.md | whitepaper.md | NatSpec | ...",
      "claim": "What the documentation states (quote or paraphrase)",
      "actual": "What the code actually implements",
      "severity": "high | medium | low",
      "location": "filename:functionName or filename:lineNumber"
    }
  ]
}

Severity criteria:
- **high**: Security-relevant drift — documentation promises a safety \
property (e.g., "linear vesting", "capped supply", "timelocked admin") \
but code does not enforce it.  Could mislead auditors or users into \
trusting non-existent protections.
- **medium**: Functional drift — documentation describes a feature \
differently from the implementation (e.g., "fee is 0.3%" vs actual 0.5%), \
but not a direct security risk.
- **low**: Cosmetic / stale docs — outdated function names, renamed \
events, or parameter descriptions that no longer match.

Focus on:
1. NatSpec @notice/@dev vs actual function behavior
2. README feature claims vs code reality
3. Whitepaper mechanism descriptions vs implementation
4. Documented access controls vs actual modifiers
5. Stated invariants vs code that can break them
"""


def _find_source_root(repo: Path) -> Path:
    for d in _SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            return candidate
    return repo


# ── Soroban / Rust source helpers ──────────────────────────────────────────

_RS_SOURCE_DIRS = ("src", "contracts", "crates", "programs")


def _find_rs_source_root(repo: Path) -> Path:
    for d in _RS_SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.rs")):
            return candidate
    return repo


def _scan_todo_fixme_hack_rs(repo: Path) -> list[str]:
    """Scan Rust source files for TODO/FIXME/HACK/XXX markers."""
    hits: list[str] = []
    source_dirs = list(_RS_SOURCE_DIRS)
    for d in source_dirs:
        src = repo / d
        if not src.is_dir():
            continue
        for rs in src.rglob("*.rs"):
            parts = rs.relative_to(repo).parts
            if "target" in parts:
                continue
            try:
                text = rs.read_text(errors="replace")
            except OSError:
                continue
            for i, line in enumerate(text.splitlines(), 1):
                m = _TODO_PATTERN.search(line)
                if m:
                    try:
                        rel = str(rs.relative_to(repo))
                    except ValueError:
                        rel = rs.name
                    hits.append(f"{rel}:{i}: {line.strip()}")
        break  # only process first found source dir
    return hits


def _collect_rs_sources(repo: Path, *, max_chars: int = 120_000) -> str:
    """Concatenate in-scope Rust source for the LLM prompt."""
    source_root = _find_rs_source_root(repo)
    parts: list[str] = []
    total = 0
    for rs in sorted(source_root.rglob("*.rs")):
        if any(p in rs.parts for p in ("target", "test", "tests")):
            continue
        try:
            text = rs.read_text(errors="replace")
        except OSError:
            continue
        header = f"// ── {rs.relative_to(repo)} ──\n"
        if total + len(header) + len(text) > max_chars:
            break
        parts.append(header + text)
        total += len(header) + len(text)
    return "\n\n".join(parts)


def _collect_sources(repo: Path, *, max_chars: int = 120_000) -> str:
    """Concatenate in-scope Solidity source for the LLM prompt."""
    source_root = _find_source_root(repo)
    parts: list[str] = []
    total = 0
    for sol in sorted(source_root.rglob("*.sol")):
        if any(p in sol.parts for p in ("node_modules", "lib", "forge-std", "openzeppelin")):
            continue
        try:
            text = sol.read_text(errors="replace")
        except OSError:
            continue
        header = f"// ── {sol.relative_to(repo)} ──\n"
        if total + len(header) + len(text) > max_chars:
            break
        parts.append(header + text)
        total += len(header) + len(text)
    return "\n\n".join(parts)


def _collect_docs(repo: Path, sds: SpecDriftSources, *, max_chars: int = 60_000) -> str:
    """Concatenate documentation content for the LLM prompt."""
    parts: list[str] = []
    total = 0

    # README
    if sds.readme:
        readme_path = repo / sds.readme
        if readme_path.exists():
            try:
                text = readme_path.read_text(errors="replace")
                header = f"## {sds.readme}\n\n"
                if total + len(header) + len(text) <= max_chars:
                    parts.append(header + text)
                    total += len(header) + len(text)
            except OSError:
                pass

    # Whitepaper (only if text-based)
    if sds.whitepaper and sds.whitepaper.endswith(".md"):
        wp_path = repo / sds.whitepaper
        if wp_path.exists():
            try:
                text = wp_path.read_text(errors="replace")
                header = f"## {sds.whitepaper}\n\n"
                if total + len(header) + len(text) <= max_chars:
                    parts.append(header + text)
                    total += len(header) + len(text)
            except OSError:
                pass

    return "\n\n".join(parts)


def generate_spec_drift_llm(
    repo: Path,
    sds: SpecDriftSources,
    fingerprint: dict,
    *,
    output_dir: Path | None = None,
    is_soroban: bool = False,
) -> list[SpecDriftItem]:
    """Detect spec-drift via LLM by comparing docs against source code.

    Returns a list of ``SpecDriftItem`` instances.
    """
    from audit_core.llm import available, complete_json, model_for_task

    if not available():
        _log("LLM backend not available, skipping spec-drift detection")
        return []

    source_text = (
        _collect_rs_sources(repo) if is_soroban else _collect_sources(repo)
    )
    lang = "Rust/Soroban" if is_soroban else "Solidity"
    if not source_text:
        _log(f"no {lang} sources found for LLM spec-drift detection")
        return []

    doc_text = _collect_docs(repo, sds)
    if not doc_text:
        _log("no documentation found for LLM spec-drift detection")
        return []

    # ── build user prompt ───────────────────────────────────────────────
    user_parts = [
        f"## Documentation\n\n{doc_text}",
        f"## {lang} Source\n\n{source_text}",
    ]

    # Include fingerprint summary if available
    contract_names = fingerprint.get("contractNames") or []
    if contract_names:
        user_parts.append(
            "## Fingerprint Summary\n\nContracts: "
            + ", ".join(contract_names[:30])
        )

    user_prompt = "\n\n".join(user_parts)

    try:
        result = complete_json(
            _SPEC_DRIFT_LLM_SYSTEM, user_prompt,
            model=model_for_task("spec_drift"),
        )
    except Exception:
        _log("LLM spec-drift detection failed")
        return []

    drafts = result.get("specDrift", [])
    if not drafts:
        _log("LLM returned no spec-drift items")
        return []

    # ── validate and convert ────────────────────────────────────────────
    valid_severities = {"high", "medium", "low"}
    items: list[SpecDriftItem] = []
    for draft in drafts:
        claim = draft.get("claim", "").strip()
        actual = draft.get("actual", "").strip()
        if not claim or not actual:
            continue
        sev = draft.get("severity", "").strip().lower()
        if sev not in valid_severities:
            sev = "low"
        items.append(SpecDriftItem(
            docSource=draft.get("docSource", "").strip(),
            claim=claim,
            actual=actual,
            severity=sev,
            location=draft.get("location", "").strip(),
        ))

    if output_dir:
        save_raw(output_dir, "llm-spec-drift", json.dumps(result, indent=2))

    _log(f"LLM detected {len(items)} spec-drift items")
    return items


# ── orchestrator ────────────────────────────────────────────────────────────


def run_doc_recon(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    llm: bool = False,
) -> Recon:
    """Phase 1.6 — Documentation & Ecosystem Recon → Recon."""
    _log("starting documentation & ecosystem recon")

    recon = Recon()

    # Detect Soroban
    framework = fingerprint.get("framework", "")
    if not framework:
        framework = scope.get("target", {}).get("framework", "")
    is_soroban = "soroban" in framework.lower() if framework else False

    # ── source markers (TODO/FIXME/HACK) ────────────────────────────────
    # Independent of git presence: a target delivered as a source snapshot
    # (no .git) must still surface developer-flagged concerns. (#953)
    todos = (
        _scan_todo_fixme_hack_rs(repo) if is_soroban
        else _scan_todo_fixme_hack(repo)
    )
    save_raw(output_dir, "todo-fixme-hack", "\n".join(todos))

    # ── git history ─────────────────────────────────────────────────────
    has_git = (repo / ".git").is_dir()
    recent: list[str] = []
    contrib_count = 0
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

        # git-cliff
        if not skip_tools:
            _run_git_cliff(repo, output_dir)
    else:
        _log(
            f"no .git directory — skipping git history "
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

    # ── LLM spec-drift detection (optional) ─────────────────────────────
    if llm:
        _log("── 1.6 LLM Spec-Drift Detection ──")
        recon.specDrift = generate_spec_drift_llm(
            repo, recon.specDriftSources, fingerprint,
            output_dir=output_dir, is_soroban=is_soroban,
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
