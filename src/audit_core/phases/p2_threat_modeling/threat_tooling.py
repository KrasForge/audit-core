"""
Phase 2.1.4 — Threat Modeling Tooling

Runs external threat-modeling and property-specification tools:
  - threagile  (YAML → risk report)
  - pytm       (Python → DFD diagrams)
  - scribble   (Solidity annotation → instrumented contracts)
  - echidna    (property-based fuzzing config)
  - certora    (CVL formal spec scaffold)
  - forge      (invariant test scaffold)

Also runs a deterministic STRIDE-per-boundary matrix (offline, no external
binary): the six STRIDE elements × each trust boundary yield ``riskClusters``,
and elements that recur across boundaries are promoted to ``topBugClasses``
(doc 2.1.5).

→ raw outputs stored in ``threat-model/raw/``; risk reports feed
  ``threat-model.json  riskClusters[]``, ``topBugClasses[]``
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import cast

from audit_core.artifact_io import write_text
from audit_core.jev import JevResult
from audit_core.models import (
    AttackTree,
    AttackTreeNode,
    BugClass,
    Hypothesis,
    RiskCluster,
    ThreatModel,
)
from audit_core.runner import log, run, save_raw, which
from audit_core.untrusted import untrusted_build_gate

PHASE = "2.1.4"

_SOURCE_DIRS = ("src", "contracts", "solidity", "protocol")
_RS_SOURCE_DIRS = ("contracts", "crates", "src", "programs")


def _log(msg: str) -> None:
    log(PHASE, msg)


def _hypothesis_text(h: object) -> str:
    """Normalised hypothesis text for dedup, accepting dicts or dataclasses."""
    if isinstance(h, dict):
        return str(h.get("hypothesis", "")).strip().lower()
    return str(getattr(h, "hypothesis", "")).strip().lower()


def _bug_class_name(bc: object) -> str:
    """Base bug-class name (without any ``[SWC-…]`` suffix), lower-cased.

    Used to dedup ``topBugClasses`` merged from 2.1.2 boundary analysis and the
    STRIDE matrix, so ``"price-manipulation [SWC-120]"`` and
    ``"price-manipulation"`` collapse to one entry.
    """
    raw = bc.get("bugClass", "") if isinstance(bc, dict) else getattr(bc, "bugClass", "")
    return str(raw).split(" [")[0].strip().lower()


def _find_source_root(repo: Path) -> Path:
    for d in _SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            return candidate
    return repo


def _find_rs_source_root(repo: Path) -> Path:
    """Find the first directory containing .rs files."""
    for d in _RS_SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.rs")):
            return candidate
    return repo


def _collect_rs_source_files(root: Path) -> list[Path]:
    """Collect .rs files under *root*, excluding ``target/``.

    The exclusion is tested against the path *relative to root*: ``rglob``
    yields absolute paths, so checking ``p.parts`` also matched ancestors of
    the checkout and dropped every source file when the target happened to sit
    under a directory called ``target``. Same defect as the spec-file filters
    below. (#2509)
    """
    return sorted(
        p for p in root.rglob("*.rs")
        if "target" not in p.relative_to(root).parts
    )


# ── tool runners ────────────────────────────────────────────────────────────

def run_threagile(
    repo: Path,
    output_dir: Path,
) -> list[RiskCluster]:
    """Run ``threagile`` against a YAML model file in the repo."""
    if not which("threagile"):
        _log("threagile not found, skipping")
        return []

    # Look for threagile model file
    model_candidates = [
        repo / "threagile-model.yaml",
        repo / "threagile-model.yml",
        repo / "threagile.yaml",
        repo / "threat-model.yaml",
    ]
    model_file = None
    for c in model_candidates:
        if c.is_file():
            model_file = c
            break

    if not model_file:
        _log("no threagile model YAML found, skipping")
        return []

    out_dir = output_dir / "threagile-output"
    out_dir.mkdir(parents=True, exist_ok=True)

    result = run(
        ["threagile", "-model", str(model_file), "-output", str(out_dir)],
        cwd=repo,
        timeout=120,
    )
    save_raw(output_dir, "threagile", result.stdout + result.stderr)

    clusters: list[RiskCluster] = []

    # Parse risk report if generated
    risk_json = out_dir / "risks.json"
    if risk_json.exists():
        try:
            risks = json.loads(risk_json.read_text())
            items = risks if isinstance(risks, list) else risks.get("risks", [])
            for risk in items:
                if not isinstance(risk, dict):
                    continue  # off-shape entry (scalar / null) — skip, don't crash
                clusters.append(RiskCluster(
                    name=cast("str", risk.get("title", risk.get("id", ""))),
                    description=risk.get("description", ""),
                    risks=[risk.get("severity", "")],
                    relatedBoundaries=[risk.get("most_relevant_technical_asset", "")],
                ))
        except (json.JSONDecodeError, OSError, UnicodeDecodeError, AttributeError, TypeError):
            _log("failed to parse threagile risks.json")

    _log(f"threagile produced {len(clusters)} risk clusters")
    return clusters


# ── untrusted target-script safety ──────────────────────────────────────────
# ``run_pytm`` is the one Phase-2 tool that *executes* a file taken from the
# audit target, i.e. arbitrary code execution on the auditor's host — the same
# hazard Phase 1 gates before building the target. It is therefore gated the
# same way: explicit operator consent, and only for a file that shows positive
# evidence of being a pytm model. (#2486)

# The decision itself lives in audit_core.untrusted — this used to be an
# independent second copy of the same env-var read, which is how the two
# drifted from the phases that never asked at all. (#3332)


def _pytm_installed() -> bool:
    """Whether the ``pytm`` package is importable by this interpreter."""
    try:
        return importlib.util.find_spec("pytm") is not None
    except (ImportError, ValueError):  # partial / broken install
        return False


#: A top-level ``import pytm`` / ``from pytm import …``: the positive evidence
#: that a candidate really is a pytm model and not some unrelated module that
#: merely happens to be named ``tm.py``. (#2486)
_PYTM_IMPORT_RE = re.compile(r"^\s*(?:from|import)\s+pytm\b", re.MULTILINE)


def _is_pytm_model(path: Path) -> bool:
    """Whether *path* imports pytm; an unreadable file is not a model."""
    try:
        return bool(_PYTM_IMPORT_RE.search(path.read_text(errors="replace")))
    except OSError:
        return False


def run_pytm(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Run a ``pytm`` model script if present.

    Gated on pytm itself rather than on ``python3``: the old guard passed on any
    host with an interpreter, so a host *without* pytm still executed the target
    script, watched it die with ``ModuleNotFoundError`` and logged "pytm
    produced no output" — an absent tool reading as a tool that found nothing.
    Selection also demands the file actually import pytm, and execution demands
    operator consent, because the file comes from the untrusted target. (#2486)
    """
    if not _pytm_installed():
        _log("pytm not installed, skipping")
        return None

    # Look for pytm model script. A name match alone is not enough — this file
    # gets executed, and ``tm.py`` is a generic module name. (#2486)
    model_file = None
    for c in (repo / "threat_model.py", repo / "tm.py", repo / "pytm_model.py"):
        if not c.is_file():
            continue
        if not _is_pytm_model(c):
            _log(f"{c.name} does not import pytm, so it is not executed")
            continue
        model_file = c
        break

    if not model_file:
        _log("no pytm model script found, skipping")
        return None

    gate = untrusted_build_gate()
    if not gate.allowed:
        # Record *why* nothing ran: a model exists, so a silent None here would
        # read as "the target has no threat-model-as-code". (#2486)
        reason = f"pytm model {model_file.name} NOT executed: {gate.reason}"
        save_raw(output_dir, "pytm", reason)
        _log(reason)
        return None

    # The pytm probe above describes *this* interpreter's import path, so run
    # the model with it rather than with whatever ``python3`` resolves to.
    # ``network=False``: a threat-model script has no reason to dial out, and
    # this is the one untrusted-code path where cutting egress costs nothing.
    result = run(
        [sys.executable or "python3", str(model_file), "--dfd"],
        cwd=repo,
        timeout=120,
        sandbox=gate.sandbox,
        network=False,
    )
    save_raw(output_dir, "pytm", result.stdout + result.stderr)

    if result.stdout.strip():
        out_file = output_dir / "pytm-dfd.dot"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        write_text(out_file, result.stdout)
        _log("pytm DFD generated")
        return str(out_file.relative_to(output_dir))

    # pytm IS installed, so distinguish a crashing model from a silent one
    # instead of reporting both as "no output". (#2486)
    if result.returncode != 0:
        _log(f"pytm model script failed (exit {result.returncode}), no DFD")
    else:
        _log("pytm produced no output")
    return None


def run_scribble(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Run ``scribble`` to instrument annotated Solidity files."""
    if not which("scribble"):
        _log("scribble not found, skipping")
        return None

    source_root = _find_source_root(repo)

    # Find annotated files (look for #invariant, #if_updated, #if_succeeds)
    annotated = []
    for sol in source_root.rglob("*.sol"):
        try:
            content = sol.read_text(errors="replace")
            if any(tag in content for tag in ("#invariant", "#if_updated", "#if_succeeds")):
                annotated.append(sol)
        except OSError:
            continue

    if not annotated:
        _log("no scribble-annotated Solidity files found, skipping")
        return None

    results_text: list[str] = []
    for sol in annotated:
        result = run(
            ["scribble", str(sol), "--output-mode", "flat"],
            cwd=repo,
            timeout=60,
        )
        results_text.append(f"--- {sol.name} ---\n{result.stdout}\n{result.stderr}")

    combined = "\n".join(results_text)
    save_raw(output_dir, "scribble", combined)

    if combined.strip():
        out_file = output_dir / "scribble-instrumented.txt"
        out_file.parent.mkdir(parents=True, exist_ok=True)
        write_text(out_file, combined)
        _log(f"scribble instrumented {len(annotated)} files")
        return str(out_file.relative_to(output_dir))

    _log("scribble produced no output")
    return None


def run_echidna_config(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Check if echidna config/properties exist and validate."""
    if not which("echidna"):
        _log("echidna not found, skipping")
        return None

    # Look for echidna config
    config_candidates = [
        repo / "echidna.yaml",
        repo / "echidna.yml",
        repo / "echidna-config.yaml",
    ]
    config_file = None
    for c in config_candidates:
        if c.is_file():
            config_file = c
            break

    # Check if there are property functions
    source_root = _find_source_root(repo)
    has_properties = False
    for sol in source_root.rglob("*.sol"):
        try:
            content = sol.read_text(errors="replace")
            if "echidna_" in content or "function echidna" in content:
                has_properties = True
                break
        except OSError:
            continue

    if not has_properties and not config_file:
        _log("no echidna properties or config found, skipping")
        return None

    info_lines = ["=== Echidna Configuration ===", ""]
    if config_file:
        info_lines.append(f"Config: {config_file}")
        try:
            info_lines.append(config_file.read_text(errors="replace"))
        except OSError:
            pass
    info_lines.append(f"Has property functions: {has_properties}")

    combined = "\n".join(info_lines)
    save_raw(output_dir, "echidna-config", combined)
    _log("echidna configuration detected")
    return "echidna-config"


def run_certora_check(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Check for Certora CVL specs in the repo."""
    if not which("certoraRun"):
        _log("certoraRun not found, skipping")
        return None

    # Look for .spec or .cvl files
    spec_files = list(repo.rglob("*.spec")) + list(repo.rglob("*.cvl"))
    # Exclude node_modules and lib — tested on the path *relative to repo*.
    # ``rglob`` yields absolute paths, so matching ``f.parts`` also matched
    # ancestors of the checkout: a target cloned under e.g. ``/work/lib/proto``
    # had every spec dropped and reported "no Certora CVL specs found", a false
    # "no formal coverage" signal for a repo that has specs. (#2509)
    spec_files = [
        f for f in spec_files
        if not {"node_modules", "lib"} & set(f.relative_to(repo).parts)
    ]

    if not spec_files:
        _log("no Certora CVL specs found, skipping")
        return None

    info_lines = ["=== Certora CVL Specs ===", ""]
    for sf in spec_files:
        info_lines.append(f"File: {sf.relative_to(repo)}")
        try:
            content = sf.read_text(errors="replace")
            # Extract invariant and rule names
            for line in content.splitlines():
                stripped = line.strip()
                if stripped.startswith("invariant ") or stripped.startswith("rule "):
                    info_lines.append(f"  {stripped.split('{')[0].strip()}")
        except OSError:
            pass
    info_lines.append("")

    combined = "\n".join(info_lines)
    save_raw(output_dir, "certora-specs", combined)
    _log(f"found {len(spec_files)} Certora spec files")
    return "certora-specs"


def run_foundry_invariant_check(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Check for Foundry invariant tests in the repo."""
    if not which("forge"):
        _log("forge not found, skipping")
        return None

    # Look for invariant test files
    test_dirs = [repo / "test", repo / "tests"]
    invariant_files: list[Path] = []
    for td in test_dirs:
        if td.is_dir():
            for sol in td.rglob("*.sol"):
                try:
                    content = sol.read_text(errors="replace")
                    if "function invariant_" in content:
                        invariant_files.append(sol)
                except OSError:
                    continue

    if not invariant_files:
        _log("no Foundry invariant tests found, skipping")
        return None

    info_lines = ["=== Foundry Invariant Tests ===", ""]
    for f in invariant_files:
        info_lines.append(f"File: {f.relative_to(repo)}")
        try:
            content = f.read_text(errors="replace")
            for line in content.splitlines():
                if "function invariant_" in line:
                    info_lines.append(f"  {line.strip()}")
        except OSError:
            pass
    info_lines.append("")

    combined = "\n".join(info_lines)
    save_raw(output_dir, "foundry-invariants", combined)
    _log(f"found {len(invariant_files)} Foundry invariant test files")
    return "foundry-invariants"


def run_stride_gpt(
    repo: Path,
    output_dir: Path,
) -> list[RiskCluster]:
    """Run ``stride-gpt`` for AI-assisted STRIDE threat modelling."""
    if not which("stride-gpt"):
        _log("stride-gpt not found, skipping")
        return []

    # Look for architecture description
    arch_candidates = [
        repo / "architecture.md",
        repo / "ARCHITECTURE.md",
        repo / "docs" / "architecture.md",
        repo / "README.md",
    ]
    arch_file = None
    for c in arch_candidates:
        if c.is_file():
            arch_file = c
            break

    if not arch_file:
        _log("no architecture description found for stride-gpt, skipping")
        return []

    result = run(
        ["stride-gpt", "analyze", "--input", str(arch_file),
         "--output", str(output_dir / "stride-gpt-threats.json")],
        cwd=repo,
        timeout=120,
    )
    save_raw(output_dir, "stride-gpt", result.stdout + result.stderr)

    clusters: list[RiskCluster] = []
    threats_file = output_dir / "stride-gpt-threats.json"
    if threats_file.exists():
        try:
            threats = json.loads(threats_file.read_text())
            items = threats if isinstance(threats, list) else threats.get("threats", [])
            for t in items:
                if not isinstance(t, dict):
                    continue  # off-shape entry (scalar / null) — skip, don't crash
                clusters.append(RiskCluster(
                    name=cast("str", t.get("title", t.get("threat", ""))),
                    description=t.get("description", ""),
                    risks=[cast("str", t.get("category", t.get("stride_category", "")))],
                    relatedBoundaries=[t.get("component", "")],
                ))
        except (json.JSONDecodeError, OSError, UnicodeDecodeError, AttributeError, TypeError):
            _log("failed to parse stride-gpt output")

    _log(f"stride-gpt produced {len(clusters)} threat clusters")
    return clusters


# ── deterministic STRIDE-per-boundary matrix (offline, no external binary) ────

# doc 2.1.5 — the six STRIDE elements, each translated to the recurring family
# of Solidity bugs it surfaces.  STRIDE is applied as a *completeness matrix*
# over the trust boundaries from 2.1.1: for every boundary we ask all six, and
# each element whose loci show up in the boundary's text (name / crossingData /
# validation / assumptions) becomes a candidate riskCluster.  An element that
# recurs across >= 2 boundaries is promoted to ``topBugClasses[]``.  This runs
# fully offline — it does not depend on the optional ``stride-gpt`` binary.
#
# Each entry: (element label, riskCluster category, bug class, framing, keywords)
_STRIDE_MATRIX: list[tuple[str, str, str, str, tuple[str, ...]]] = [
    (
        "spoofing",
        "spoofing / auth-bypass",
        "signature-replay",
        "Boundary trusts an identity it never verifies: tx.origin auth, "
        "unbound ecrecover, replayable signatures, or a forged callback source",
        (
            "auth", "tx.origin", "signature", "signed", "ecrecover", "permit",
            "eip-712", "eip712", "domain separator", "nonce", "callback",
            "hook", "onerc", "receive", "bridge", "cross-chain", "lzreceive",
            "ccipreceive", "relayer", "keeper", "sender", "msg.sender",
            "identity", "user", "phish", "impersonat",
        ),
    ),
    (
        "tampering",
        "tampering / unprotected-setter",
        "price-manipulation",
        "State or parameters that should be fixed can be moved: unprotected "
        "setters, donation/price skew, delegatecall storage collision, or "
        "unvalidated oracle input",
        (
            "setter", "param", "config", "oracle", "price", "ratio",
            "donation", "balance", "delegatecall", "storage", "reserve",
            "totalassets", "totalsupply", "supply", "mint", "accounting",
            "state", "value", "data", "token", "asset", "fee", "rate",
            "collateral", "position", "implementation", "initialize",
        ),
    ),
    (
        "repudiation",
        "repudiation / missing-events",
        "missing-events",
        "Privileged or state-changing action may not be attributable: missing "
        "or under-parameterised events blind off-chain monitoring",
        (
            "event", "emit", "log", "admin", "owner", "privileged", "upgrade",
            "pause", "sweep", "rescue", "grant", "role", "governance",
            "timelock", "multisig", "parameter", "config",
        ),
    ),
    (
        "information-disclosure",
        "info-disclosure / on-chain-secret",
        "on-chain-secret",
        "Design relies on secrecy of on-chain data: private vars, a weak "
        "commit-reveal, or sealed bids exposed in the mempool",
        (
            "private", "secret", "commit", "reveal", "auction", "sealed",
            "bid", "mempool", "hidden", "confidential", "seed", "randomness",
            "rng", "whitelist", "threshold",
        ),
    ),
    (
        "denial-of-service",
        "dos / griefing",
        "unbounded-loop",
        "A cheap action makes an expensive-to-others function unusable: "
        "unbounded loops, reverting push payments, or storage-slot exhaustion",
        (
            "loop", "batch", "queue", "unbounded", "gas", "grief", "push",
            "distribute", "payout", "refund", "settlement", "iterate",
            "array", "liveness", "automation", "keeper", "revert",
            "liquidat", "epoch",
        ),
    ),
    (
        "elevation-of-privilege",
        "eop / privilege-escalation",
        "access-control",
        "An unprivileged actor gains privileged capability: delegatecall to "
        "attacker logic, a reinit/unprotected initializer, or role escalation",
        (
            "delegatecall", "initialize", "initializer", "proxy",
            "implementation", "upgrade", "beacon", "diamond", "facet", "role",
            "grantrole", "admin", "owner", "privileged", "governance",
            "multisig", "minter", "pauser", "escalat",
        ),
    ),
]


def _boundary_stride_text(boundary: dict | str) -> str:
    """Searchable text for a trust boundary (name + crossingData + validation +
    assumptions), lower-cased — mirrors 2.1.2's boundary matcher so the STRIDE
    keywords see the same evidence the boundary questionnaire does."""
    if not isinstance(boundary, dict):
        return str(boundary).lower()
    parts: list[str] = [str(boundary.get("name", ""))]
    for key in ("crossingData", "validation", "assumptions"):
        v = boundary.get(key)
        if isinstance(v, list):
            parts.append(" ".join(str(x) for x in v))
        elif v:
            parts.append(str(v))
    return " ".join(parts).lower()


# ── typed-decision model: the six STRIDE cells from the code (#3755) ────────
#
# Tampering fires on "state", "value", "data" or "token", which is nearly
# every boundary, so the keyword matrix says little per target. With the
# model on, one request per boundary asks six Nouls over the boundary record
# and the functions that cross it. A "yes" fills the cell, a "no" empties a
# keyword cell, an unsure answer leaves the keyword cell as it was; each cell
# the model decided carries its record beside the keyword hit.


def _stride_questions() -> dict:
    from audit_core.jev import Noul

    return {
        label: Noul(
            f"STRIDE {label}: is this boundary exposed to it in the code "
            f"shown? {framing}. Answer yes only when the code crossing the "
            f"boundary lets it happen; a read-only or fully guarded crossing is "
            f"not exposed.")
        for label, _category, _bug_class, framing, _kw in _STRIDE_MATRIX
    }


def _ask_stride_answers(
    trust_boundaries: list, repo: Path | None, output_dir: Path | None,
) -> dict[int, JevResult]:
    from audit_core import jev

    if repo is None or not jev.enabled():
        return {}
    from audit_core.phases.p2_threat_modeling import jev_p2

    questions = _stride_questions()
    requests = []
    index: list[int] = []
    for idx, b in enumerate(trust_boundaries):
        if not isinstance(b, dict) or not b.get("name"):
            continue
        refs = jev_p2.candidate_functions(repo, jev_p2.terms_of(
            b.get("name"), b.get("validation"), b.get("crossingData")))
        state = jev_p2.code_state(repo, refs, context={"boundary": {
            k: b.get(k) for k in ("name", "crossingData", "validation", "assumptions", "riskLevel")}})
        requests.append((state, questions,
                         f"{jev_p2.THREAT_MODEL}#riskClusters[stride={b.get('name')}]"))
        index.append(idx)
    results = jev_p2.session(output_dir).ask_many(requests)
    return {idx: r for idx, r in zip(index, results, strict=True) if r}


def run_stride_matrix(
    trust_boundaries: list[dict],
    *,
    repo: Path | None = None,
    output_dir: Path | None = None,
) -> tuple[list[RiskCluster], list[BugClass]]:
    """Deterministic STRIDE-per-boundary enumeration (doc 2.1.5).

    Applies the six STRIDE elements as a completeness matrix over every trust
    boundary — no ``stride-gpt`` binary and no LLM, so an offline default run
    still produces STRIDE risk clusters.  Every element relevant to a boundary
    becomes a candidate :class:`RiskCluster` named ``"<boundary> — <element>"``;
    a bug class that recurs across >= 2 boundaries is promoted to a
    :class:`BugClass` for ``topBugClasses[]``.

    Returns ``(clusters, top_bug_classes)``.
    """
    clusters: list[RiskCluster] = []
    # bug class → (element label, set of boundary names it fired on).  A class
    # counts once per boundary even if several of its keywords hit.
    bug_class_hits: dict[str, tuple[str, set[str]]] = {}
    answers = _ask_stride_answers(trust_boundaries, repo, output_dir)

    for b_idx, boundary in enumerate(trust_boundaries):
        b_name = (
            boundary.get("name", "") if isinstance(boundary, dict) else str(boundary)
        )
        text = _boundary_stride_text(boundary)
        if not text.strip():
            continue
        result = answers.get(b_idx)
        for label, category, bug_class, framing, keywords in _STRIDE_MATRIX:
            keyword_hit = any(kw in text for kw in keywords)
            record: dict = {}
            fires = keyword_hit
            a = result.get(label) if result is not None else None
            if a is not None:
                from audit_core import jev

                st = jev.noul_state(a)
                fires = st == "yes" or (st == "unknown" and keyword_hit)
                record = {"stride": a.record(heuristicValue=keyword_hit)}
            if not fires:
                continue  # empty cell — a defensible N/A for this boundary
            clusters.append(RiskCluster(
                name=f"{b_name}: {label}",
                description=f"{framing} [{category}]",
                risks=[category],
                relatedBoundaries=[b_name],
                jev=record,
            ))
            bug_class_hits.setdefault(bug_class, (label, set()))[1].add(b_name)

    # Promote bug classes recurring across >= 2 boundaries (doc 2.1.5: "where
    # the same element recurs across boundaries … promote to topBugClasses[]").
    top_bug_classes: list[BugClass] = []
    for bug_class, (label, names) in sorted(
        bug_class_hits.items(), key=lambda kv: (-len(kv[1][1]), kv[0])
    ):
        if len(names) < 2:
            continue
        top_bug_classes.append(BugClass(
            bugClass=bug_class,
            rationale=f"STRIDE {label} recurs across {len(names)} trust boundaries",
        ))

    _log(
        f"STRIDE matrix: {len(clusters)} clusters over {len(trust_boundaries)} "
        f"boundaries, {len(top_bug_classes)} promoted bug classes"
    )
    return clusters, top_bug_classes


def run_horus(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Run ``horus`` symbolic execution check."""
    if not which("horus"):
        _log("horus not found, skipping")
        return None

    source_root = _find_source_root(repo)
    sol_files = list(source_root.rglob("*.sol"))
    if not sol_files:
        _log("no Solidity files found for horus, skipping")
        return None

    results_text: list[str] = ["=== Horus Symbolic Analysis ===", ""]
    for sol in sol_files[:10]:  # Limit to first 10 files
        result = run(
            ["horus", "check", "--contract", str(sol)],
            cwd=repo,
            timeout=120,
        )
        if result.stdout.strip():
            results_text.append(f"--- {sol.name} ---")
            results_text.append(result.stdout)

    combined = "\n".join(results_text)
    save_raw(output_dir, "horus", combined)

    if len(results_text) > 2:
        _log(f"horus analysed {min(len(sol_files), 10)} files")
        return "horus"

    _log("horus produced no output")
    return None


def run_halmos(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Check for Halmos symbolic tests and run them."""
    if not which("halmos"):
        _log("halmos not found, skipping")
        return None

    # Look for symbolic test files (check_ prefix convention)
    test_dirs = [repo / "test", repo / "tests"]
    symbolic_files: list[Path] = []
    for td in test_dirs:
        if td.is_dir():
            for sol in td.rglob("*.sol"):
                try:
                    content = sol.read_text(errors="replace")
                    if "function check_" in content:
                        symbolic_files.append(sol)
                except OSError:
                    continue

    if not symbolic_files:
        _log("no Halmos symbolic tests found, skipping")
        return None

    info_lines = ["=== Halmos Symbolic Tests ===", ""]
    for f in symbolic_files:
        info_lines.append(f"File: {f.relative_to(repo)}")
        try:
            content = f.read_text(errors="replace")
            for line in content.splitlines():
                if "function check_" in line:
                    info_lines.append(f"  {line.strip()}")
        except OSError:
            pass
    info_lines.append("")

    combined = "\n".join(info_lines)
    save_raw(output_dir, "halmos", combined)
    _log(f"found {len(symbolic_files)} Halmos symbolic test files")
    return "halmos"


def run_kontrol(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Check for Kontrol (KEVM) specs in the repo."""
    if not which("kontrol"):
        _log("kontrol not found, skipping")
        return None

    # Look for Kontrol/KEVM spec files
    spec_candidates = list(repo.rglob("*.k")) + list(repo.rglob("kontrol.toml"))
    # Relative to repo, not absolute — see run_certora_check. (#2509)
    spec_candidates = [
        f for f in spec_candidates
        if not {"node_modules", "lib"} & set(f.relative_to(repo).parts)
    ]

    if not spec_candidates:
        _log("no Kontrol specs found, skipping")
        return None

    info_lines = ["=== Kontrol (KEVM) Specs ===", ""]
    for sf in spec_candidates:
        info_lines.append(f"File: {sf.relative_to(repo)}")
    info_lines.append("")

    combined = "\n".join(info_lines)
    save_raw(output_dir, "kontrol", combined)
    _log(f"found {len(spec_candidates)} Kontrol spec files")
    return "kontrol"


def run_medusa_check(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Check for Medusa fuzzing config and property tests."""
    if not which("medusa"):
        _log("medusa not found, skipping")
        return None

    # Look for medusa config
    config_candidates = [
        repo / "medusa.json",
        repo / ".medusa.json",
    ]
    config_file = None
    for c in config_candidates:
        if c.is_file():
            config_file = c
            break

    # Check for property functions (same as Echidna)
    source_root = _find_source_root(repo)
    has_properties = False
    for sol in source_root.rglob("*.sol"):
        try:
            content = sol.read_text(errors="replace")
            if "function fuzz_" in content or "function invariant_" in content:
                has_properties = True
                break
        except OSError:
            continue

    if not has_properties and not config_file:
        _log("no Medusa config or property tests found, skipping")
        return None

    info_lines = ["=== Medusa Fuzzer Configuration ===", ""]
    if config_file:
        info_lines.append(f"Config: {config_file}")
        try:
            info_lines.append(config_file.read_text(errors="replace"))
        except OSError:
            pass
    info_lines.append(f"Has property functions: {has_properties}")

    combined = "\n".join(info_lines)
    save_raw(output_dir, "medusa", combined)
    _log("medusa configuration detected")
    return "medusa"


def run_ityfuzz_check(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Check for ItyFuzz configuration in the repo."""
    if not which("ityfuzz"):
        _log("ityfuzz not found, skipping")
        return None

    # Look for ityfuzz config
    config_candidates = [
        repo / "ityfuzz.toml",
        repo / ".ityfuzz.toml",
        repo / "ityfuzz.yaml",
    ]
    config_file = None
    for c in config_candidates:
        if c.is_file():
            config_file = c
            break

    source_root = _find_source_root(repo)
    has_sol = any(source_root.rglob("*.sol"))

    if not has_sol and not config_file:
        _log("no Solidity files or ItyFuzz config found, skipping")
        return None

    info_lines = ["=== ItyFuzz Configuration ===", ""]
    if config_file:
        info_lines.append(f"Config: {config_file}")
        try:
            info_lines.append(config_file.read_text(errors="replace"))
        except OSError:
            pass
    info_lines.append(f"Solidity source available: {has_sol}")

    combined = "\n".join(info_lines)
    save_raw(output_dir, "ityfuzz", combined)
    _log("ityfuzz configuration detected")
    return "ityfuzz"


# ── Soroban tool runners ───────────────────────────────────────────────────


def run_cargo_fuzz_check(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Check for cargo-fuzz / libfuzzer configuration in the repo."""
    fuzz_dir = repo / "fuzz"
    has_fuzz_dir = fuzz_dir.is_dir() and any(fuzz_dir.rglob("*.rs"))

    cargo_toml = repo / "Cargo.toml"
    has_cargo_fuzz = False
    if cargo_toml.is_file():
        try:
            text = cargo_toml.read_text(errors="replace")
            has_cargo_fuzz = "cargo-fuzz" in text or "libfuzzer" in text
        except OSError:
            pass

    if not has_fuzz_dir and not has_cargo_fuzz:
        _log("no cargo-fuzz configuration found, skipping")
        return None

    info_lines = ["=== Cargo Fuzz Configuration ===", ""]
    info_lines.append(f"Fuzz directory: {has_fuzz_dir}")
    info_lines.append(f"Cargo.toml references: {has_cargo_fuzz}")
    if has_fuzz_dir:
        for rs in sorted(fuzz_dir.rglob("*.rs")):
            info_lines.append(f"  {rs.relative_to(repo)}")

    combined = "\n".join(info_lines)
    save_raw(output_dir, "cargo-fuzz", combined)
    _log("cargo-fuzz configuration detected")
    return "cargo-fuzz"


def run_proptest_check(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Check for proptest property-based testing in Rust sources."""
    rs_root = _find_rs_source_root(repo)
    proptest_files: list[str] = []

    for rs in _collect_rs_source_files(rs_root):
        try:
            text = rs.read_text(errors="replace")
        except OSError:
            continue
        if "proptest!" in text or "use proptest" in text:
            proptest_files.append(str(rs.relative_to(repo)))

    if not proptest_files:
        _log("no proptest usage found, skipping")
        return None

    info_lines = ["=== Proptest Configuration ===", ""]
    info_lines.append(f"Files with proptest: {len(proptest_files)}")
    for f in proptest_files:
        info_lines.append(f"  {f}")

    combined = "\n".join(info_lines)
    save_raw(output_dir, "proptest", combined)
    _log("proptest configuration detected")
    return "proptest"


def run_cargo_audit_check(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Check for cargo-audit availability and Cargo.lock."""
    if not which("cargo-audit") and not which("cargo"):
        _log("cargo-audit / cargo not found, skipping")
        return None

    lock_file = repo / "Cargo.lock"
    if not lock_file.is_file():
        _log("no Cargo.lock found, skipping cargo-audit")
        return None

    info_lines = ["=== Cargo Audit ===", ""]
    info_lines.append(f"Cargo.lock: {lock_file}")
    info_lines.append(f"cargo-audit available: {bool(which('cargo-audit'))}")

    combined = "\n".join(info_lines)
    save_raw(output_dir, "cargo-audit", combined)
    _log("cargo-audit configuration detected")
    return "cargo-audit"


def run_stellar_cli_check(
    repo: Path,
    output_dir: Path,
) -> str | None:
    """Check for stellar/soroban CLI availability."""
    stellar = which("stellar") or which("soroban")
    if not stellar:
        _log("stellar/soroban CLI not found, skipping")
        return None

    has_soroban = any([
        (repo / "Cargo.toml").is_file(),
        (repo / "soroban-settings.json").is_file(),
        any(repo.rglob("*.wasm")),
    ])

    if not has_soroban:
        _log("no Soroban project markers found, skipping")
        return None

    info_lines = ["=== Stellar / Soroban CLI ===", ""]
    info_lines.append(f"CLI: {stellar}")

    combined = "\n".join(info_lines)
    save_raw(output_dir, "stellar-cli", combined)
    _log("stellar/soroban CLI detected")
    return "stellar-cli"


# ── attack tree templates ───────────────────────────────────────────────────

def _leaf(
    goal: str, *, feasibility: str = "", mitigated: bool = False,
    description: str = "",
) -> AttackTreeNode:
    return AttackTreeNode(
        goal=goal, type="LEAF", feasibility=feasibility, mitigated=mitigated,
        description=description,
    )


def _or(goal: str, children: list[AttackTreeNode], **kw: object) -> AttackTreeNode:
    return AttackTreeNode(goal=goal, type="OR", children=children, **kw)  # type: ignore[arg-type]


def _and(goal: str, children: list[AttackTreeNode], **kw: object) -> AttackTreeNode:
    return AttackTreeNode(goal=goal, type="AND", children=children, **kw)  # type: ignore[arg-type]


_PROTOCOL_TEMPLATES: dict[str, tuple[str, AttackTreeNode]] = {}

# Feasibility levels ordered from least- to most-feasible. Used to roll up
# aggregate feasibility for AND/OR sub-goals. "" / unknown values are ignored.
_FEASIBILITY_ORDER: tuple[str, ...] = ("low", "medium", "high")
_FEASIBILITY_RANK: dict[str, int] = {v: i for i, v in enumerate(_FEASIBILITY_ORDER)}


def _rollup_feasibility(node: AttackTreeNode) -> str:
    """Propagate aggregate feasibility bottom-up through AND/OR sub-goals.

    A leaf's feasibility is its own authored value. For an internal goal the
    aggregate is derived from its children (rolled up first, depth-first):

    * ``AND`` — the whole path is only as feasible as its *least*-feasible link,
      so we take the minimum child feasibility.
    * ``OR`` — the goal is reachable via its *most*-feasible branch, so we take
      the maximum child feasibility.

    Children with empty/unknown feasibility are ignored. If a node has no
    children with a known feasibility, its own feasibility is left unchanged
    (typically ``""``). Returns the node's resulting feasibility.
    """
    if not node.children:
        return node.feasibility

    ranks = [
        _FEASIBILITY_RANK[f]
        for f in (_rollup_feasibility(child) for child in node.children)
        if f in _FEASIBILITY_RANK
    ]
    if ranks:
        agg = min(ranks) if node.type == "AND" else max(ranks)
        node.feasibility = _FEASIBILITY_ORDER[agg]
    return node.feasibility


def _register(proto_type: str, tree_id: str, root: AttackTreeNode) -> None:
    _rollup_feasibility(root)
    _PROTOCOL_TEMPLATES[tree_id] = (proto_type, root)


# Vault / ERC-4626
_register("vault", "vault-exploit", _or("Exploit vault", [
    _leaf("First depositor inflation attack", feasibility="high"),
    _leaf("Rounding direction: deposit rounds up shares, withdraw rounds down", feasibility="high"),
    _leaf("Stale totalAssets from unharvested yield", feasibility="medium"),
    _leaf("Donate-to-vault to manipulate share price", feasibility="medium"),
    _leaf("Preview vs execution divergence", feasibility="medium"),
]))

# Bridge — several goals are genuinely multi-step (AND), not single bugs.
_register("bridge", "bridge-exploit", _or("Exploit bridge", [
    _and("Replay a valid message on the destination (missing nonce)", [
        _leaf("Capture a legitimate cross-chain message and its proof", feasibility="high"),
        _leaf("Resubmit it before any nonce / dedup marks it consumed", feasibility="high"),
    ]),
    _leaf("Spoof source chain sender (unchecked origin)", feasibility="high"),
    _and("Mint on destination without a matching burn on source", [
        _leaf("Forge or replay a deposit/burn event the source never emitted", feasibility="high"),
        _leaf("Pass destination-side source / sender verification", feasibility="high"),
        _leaf("Trigger the mint before the source settlement is reconciled", feasibility="medium"),
    ]),
    _leaf("Stuck funds via failed message with no retry", feasibility="medium"),
    _leaf("Decimal mismatch between chains", feasibility="medium"),
]))

# Upgradeable system
_register("upgradeable", "upgrade-exploit", _or("Exploit upgrade", [
    _leaf("Initialize implementation directly (uninitialized proxy)", feasibility="high"),
    _and("Front-run an upgrade to exploit the new layout", [
        _leaf("Observe the pending upgrade transaction in the mempool", feasibility="medium"),
        _leaf("Insert a state-manipulating transaction ordered before it", feasibility="medium"),
        _leaf("Exploit the shifted storage / new logic once the upgrade lands", feasibility="medium"),
    ]),
    _leaf("Race between upgrade tx and reinitializer tx", feasibility="medium"),
    _leaf("Storage slot collision after upgrade (shifted layout)", feasibility="high"),
    _leaf("Upgrade to malicious implementation (missing access control)", feasibility="high"),
]))

# ZK protocol
_register("zk", "zk-exploit", _or("Break privacy / soundness", [
    # This leaf was emitted for years with no detector behind it: every ZK pass
    # read the verifier contract, none the circuit. It now names the two that
    # read constraints, so the p3 lane it routes to has a tool to run. (#3705)
    _leaf("Under-constrained circuit (invalid proof accepted)", feasibility="high",
          description=(
              "Detected by p3 circom_scan (toolchain-free constraint shapes: "
              "unconstrained <-- assignment, assert() as a constraint, missing "
              "range check, unconstrained division, unbound public signal) and "
              "circomspect_analysis (dataflow, needs circomspect); the circuit "
              "itself via the circom-* pack.")),
    _leaf("Nullifier reuse (double-spend)", feasibility="high"),
    _leaf("Public inputs leak private data (privacy break)", feasibility="medium"),
    _leaf("Proof replay across contexts (missing domain binding)", feasibility="medium"),
    _leaf("Fiat-Shamir transcript manipulation (proof malleability)", feasibility="low"),
]))

# Governance
_register("governance", "governance-takeover", _or("Governance takeover", [
    _and("Acquire majority voting power with a flash loan (no snapshot)", [
        _leaf("Flash-borrow the governance token in-block", feasibility="high"),
        _leaf("Cast the vote or create+queue a proposal in the same block", feasibility="high"),
        _leaf("Repay the flash loan in the same transaction", feasibility="high"),
    ]),
    _leaf("Timelock bypass (zero delay, direct execution)", feasibility="high"),
    _leaf("Proposal ID collision (overwrite legitimate proposal)", feasibility="medium"),
    _leaf("Cancel without authorization (grief governance)", feasibility="medium"),
    _and("Self-upgrade the governor bypassing the timelock", [
        _leaf("Obtain a passing proposal (see flash-loan / low-quorum paths)", feasibility="medium"),
        _leaf("Have the proposal call the governor's own upgrade entrypoint", feasibility="high"),
        _leaf("Execute without the timelock delay guarding upgrades", feasibility="high"),
    ]),
]))

# Lending
_register("lending", "lending-exploit", _or("Exploit lending protocol", [
    _leaf("Oracle manipulation gives a bad liquidation price", feasibility="high"),
    _leaf("Bad debt accumulation via dust positions", feasibility="medium"),
    _leaf("Interest rate manipulation via flash loan utilization spike", feasibility="medium"),
    _leaf("Liquidation bonus exceeds collateral (underwater position)", feasibility="medium"),
    _leaf("Borrow-without-collateral via callback reentrancy", feasibility="high"),
]))

# DEX / AMM
_register("dex", "dex-exploit", _or("Exploit DEX / AMM", [
    _leaf("Sandwich attack via missing slippage / deadline", feasibility="high"),
    _leaf("Spot-price oracle manipulation (same-block)", feasibility="high"),
    _leaf("LP share inflation (first depositor variant)", feasibility="medium"),
    _leaf("Fee-on-transfer token breaks constant-product assumption", feasibility="medium"),
    _leaf("Reentrancy during swap callback drains reserves", feasibility="high"),
]))

# ── Soroban-specific attack tree templates ──────────────────────────────────

# Soroban auth bypass
_register("soroban-auth", "soroban-auth-bypass", _or("Bypass Soroban authorization", [
    _leaf("Missing require_auth on privileged function", feasibility="high"),
    _leaf("Impersonate admin via unchecked Address parameter", feasibility="high"),
    _leaf("Bypass multi-sig by calling sub-invocations directly", feasibility="medium"),
    _leaf("Auth context not verified for cross-contract calls", feasibility="medium"),
    _leaf("Stale admin after transfer, with no two-step handover", feasibility="medium"),
]))

# Soroban cross-contract invocation
_register("soroban-cross-contract", "soroban-cross-contract-exploit", _or(
    "Exploit cross-contract invocation", [
        _leaf("Re-enter via cross-contract callback", feasibility="medium"),
        _leaf("Call untrusted contract address from user input", feasibility="high"),
        _leaf("Return value not validated from external invoke", feasibility="high"),
        _leaf("Dependency contract upgraded to malicious version", feasibility="medium"),
        _leaf("Resource griefing via unbounded cross-contract loop", feasibility="medium"),
    ],
))

# Soroban storage / TTL lifecycle
_register("soroban-storage", "soroban-ttl-exploit", _or(
    "Exploit storage / TTL lifecycle", [
        _leaf("Critical state expires due to insufficient TTL extension", feasibility="high"),
        _leaf("Temporary storage treated as persistent (data loss)", feasibility="high"),
        _leaf("TTL extension front-run to grief storage costs", feasibility="medium"),
        _leaf("Instance storage bloat causes upgrade failure", feasibility="medium"),
        _leaf("Storage key collision between different data types", feasibility="low"),
    ],
))

# Soroban WASM upgrade
_register("soroban-upgrade", "soroban-wasm-upgrade-exploit", _or(
    "Exploit WASM upgrade mechanism", [
        _leaf("Upgrade function callable without admin auth", feasibility="high"),
        _leaf("No event emitted on upgrade, so takeover is silent", feasibility="medium"),
        _leaf("Storage layout incompatibility after upgrade", feasibility="high"),
        _leaf("Race between upgrade and pending transactions", feasibility="medium"),
        _leaf("Malicious WASM deployed via compromised build pipeline", feasibility="low"),
    ],
))

# Soroban resource exhaustion
_register("soroban-resource", "soroban-resource-exhaustion", _or(
    "Resource / compute exhaustion", [
        _leaf("Unbounded loop exceeds CPU instruction limit", feasibility="high"),
        _leaf("Large Vec/Map operations exceed memory limit", feasibility="high"),
        _leaf("Excessive ledger reads/writes in single transaction", feasibility="medium"),
        _leaf("Event emission flood raises transaction cost", feasibility="medium"),
        _leaf("Panic unwinding causes unexpected state rollback", feasibility="medium"),
    ],
))


# boundary_analysis names its DeFiHackLabs matches
# "<boundary> — known exploit pattern: <category>", and one of those categories
# is literally "bridge-exploit". Scanning the whole cluster name for "bridge"
# therefore read audit-core's own annotation vocabulary back as evidence the
# target has a bridge: a Compound V2 fork whose only match was
# "Protocol ↔ EIP-712 / Permit — known exploit pattern: bridge-exploit" got a
# full bridge attack tree. Keep the boundary half (real evidence), drop the
# label half. (#3292)
_PATTERN_LABEL = ", known exploit pattern:"


def _cluster_evidence(name: object) -> str:
    """A risk-cluster name with audit-core's own pattern label stripped."""
    if not isinstance(name, str):
        return ""
    return name.partition(_PATTERN_LABEL)[0]


def _origin_key(text: object) -> str:
    """The evidence a boundary/cluster label rests on, normalised for dedup.

    A risk cluster is named ``"<boundary>: <what it exposes>"``, so several
    clusters derived from one boundary share a prefix. Keeping the first two
    colon-separated segments collapses them onto their origin while keeping two
    genuinely different boundaries apart. (#3313)
    """
    if not isinstance(text, str):
        return ""
    return ": ".join(p.strip() for p in text.split(":")[:2]).lower().strip()


def _detect_protocol_types(
    fingerprint: dict,
    trust_boundaries: list[dict],
    risk_clusters: list[dict],
) -> list[str]:
    """Detect which protocol-type templates to instantiate."""
    types: set[str] = set()

    # From fingerprint category / specialistModule / compositionModel
    cat = (fingerprint.get("category", "") or "").lower()
    module = (fingerprint.get("specialistModule", "") or "").lower()
    composition = (fingerprint.get("compositionModel", "") or "").lower()

    if any(k in cat for k in ("vault", "erc-4626", "erc4626", "yield")):
        types.add("vault")
    if any(k in cat for k in ("bridge", "cross-chain", "crosschain")):
        types.add("bridge")
    if any(k in cat for k in ("lending", "borrow", "cdp", "money-market")):
        types.add("lending")
    if any(k in cat for k in ("dex", "amm", "swap", "exchange")):
        types.add("dex")
    if any(k in cat for k in ("governance", "dao", "voting")):
        types.add("governance")
    if any(k in cat for k in ("zk", "zero-knowledge", "snark", "stark")):
        types.add("zk")

    for src in (module, composition):
        if "vault" in src:
            types.add("vault")
        if "bridge" in src:
            types.add("bridge")
        if "lending" in src:
            types.add("lending")
        if "governance" in src:
            types.add("governance")
        if "zk" in src:
            types.add("zk")

    # From ERCs
    ercs = {str(e).lower() for e in fingerprint.get("ercsDetected", [])}
    if ercs & {"erc-4626", "erc4626", "4626"}:
        types.add("vault")

    # From upgrade model
    upgrade = (fingerprint.get("upgradeModel", "") or "").lower()
    if upgrade and upgrade != "none":
        types.add("upgradeable")

    # From trust boundaries / risk clusters. Each entry is counted separately:
    # a whole protocol template rests on this, and one label mentioning a word
    # is not evidence that the protocol IS that type. A single async boundary
    # called "governance-proposal" instantiated the governance-takeover tree for
    # a Cosmos bridge, which then produced five flash-loan-governance attack
    # scenarios as the analysis of a contract with no token, no proposals and no
    # timelock. Corroboration across two distinct entries is the cheapest guard
    # that keeps a one-off mention from asserting a protocol class. (#3313)
    # Deduplicated by ORIGIN, because risk clusters are derived FROM trust
    # boundaries: one async boundary named "governance-proposal" produced seven
    # clusters, and counting those as seven witnesses is counting one fact seven
    # times. `_origin_key` collapses a cluster back onto the boundary it came
    # from, so corroboration means two genuinely independent mentions.
    entries = {
        _origin_key(b.get("name", "")) for b in trust_boundaries
        if isinstance(b, dict)
    } | {
        _origin_key(_cluster_evidence(c.get("name", ""))) for c in risk_clusters
        if isinstance(c, dict)
    }
    entries.discard("")

    def _corroborated(keyword: str) -> bool:
        return sum(1 for e in entries if keyword in e) >= 2

    if _corroborated("governance") and "governance" not in types:
        types.add("governance")
    if _corroborated("oracle") and not types & {"lending", "dex"}:
        types.add("lending")
    if _corroborated("bridge"):
        types.add("bridge")

    # From framework — Soroban-specific types
    framework = (fingerprint.get("framework", "") or "").lower()
    if framework == "soroban":
        types.add("soroban-auth")
        types.add("soroban-storage")
        types.add("soroban-cross-contract")
        types.add("soroban-resource")
        if upgrade and upgrade != "none":
            types.add("soroban-upgrade")
        if any(k in cat for k in ("wasm", "upgrade")):
            types.add("soroban-upgrade")

    return sorted(types)


# ── typed-decision model: template selection from the shared answer (#3762) ─
#
# The keyword pass above is the third protocol-type guess in the pipeline, and
# it once instantiated a governance-takeover tree for a Cosmos bridge (#3313,
# #3292). Rows 0.7 and 1.2 ask the model the protocol type (a Choice) and the
# category buckets (a Noul each); the questions are defined once in
# audit_core.jev_questions and their answers sit in jev-decisions.json. This
# asks nothing: it reads those answers by question text and lets them
# arbitrate the six template types they cover. At or above NOUL_YES a type is
# instantiated; at or below NOUL_NO, from a category Noul or from a confident
# Choice, it is not; in between, or with no upstream answer, the keyword
# answer stands. Types the answers do not cover (upgradeable, the Soroban
# trees) are never touched.

_TREE_TYPE_EVIDENCE: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "vault": (frozenset({"vault", "yield-aggregator", "asset-management", "yield-tokenization"}),
              frozenset({"vault-erc4626"})),
    "bridge": (frozenset({"bridge"}), frozenset({"bridge-messaging"})),
    "lending": (frozenset({"lending", "stablecoin"}), frozenset({"lending-cdp"})),
    "dex": (frozenset({"amm", "orderbook-dex", "aggregator-router"}), frozenset({"amm-dex"})),
    "governance": (frozenset({"governance", "dao-treasury"}), frozenset({"governance-timelock"})),
    "zk": (frozenset({"zk"}), frozenset()),
}


def _upstream_type_evidence(output_dir: Path | None) -> dict[str, dict]:
    """``tree type -> {probability, decisionId, source, decisive}`` from p0/p1."""
    from audit_core import jev
    from audit_core.jev_questions import PROTOCOL_CATEGORY, PROTOCOL_TYPE

    if output_dir is None or not jev.enabled():
        return {}
    category_q = {q.instructions: bucket for bucket, q in PROTOCOL_CATEGORY.items()}
    best: dict[str, dict] = {}

    def offer(ttype: str, p: float, did: str, source: str, decisive: bool) -> None:
        cur = best.get(ttype)
        if cur is None or p > cur["probability"]:
            best[ttype] = {"probability": round(p, 4), "decisionId": did,
                           "source": source, "decisive": decisive or bool(cur and cur["decisive"])}
        elif decisive:
            cur["decisive"] = True

    for r in jev.load_decisions(output_dir).get("decisions") or []:
        if not isinstance(r, dict):
            continue
        q = str(r.get("question") or "")
        did = str(r.get("id") or "")
        if q == PROTOCOL_TYPE.instructions and r.get("primitive") == "choice":
            probs = r.get("probabilities") or {}
            confident = float(r.get("confidence") or 0) >= jev.CHOICE_MIN_CONFIDENCE
            for ttype, (labels, _b) in _TREE_TYPE_EVIDENCE.items():
                p = max((float(probs.get(lab) or 0.0) for lab in labels), default=0.0)
                offer(ttype, p, did, "protocolType", confident)
        elif q in category_q and r.get("primitive") == "noul":
            bucket = category_q[q]
            for ttype, (_l, buckets) in _TREE_TYPE_EVIDENCE.items():
                if bucket in buckets:
                    offer(ttype, float(r.get("probability") or 0.0), did, "category", True)
    return best


def _arbitrate_protocol_types(
    heuristic: list[str], evidence: dict[str, dict],
) -> tuple[list[str], dict[str, dict]]:
    """The template types to build, and the record for each the model decided."""
    from audit_core import jev

    chosen = set(heuristic)
    records: dict[str, dict] = {}
    for ttype, ev in evidence.items():
        p = ev["probability"]
        kw = ttype in heuristic
        if p >= jev.NOUL_YES:
            chosen.add(ttype)
        elif p <= jev.NOUL_NO and ev["decisive"]:
            chosen.discard(ttype)
        else:
            continue
        records[ttype] = {"decisionId": ev["decisionId"], "probability": p,
                          "source": ev["source"], "heuristicValue": kw}
    return sorted(chosen), records


# A boundary's validation only counts as a defense when it reads as an actual
# check/control, not a bare description of what crosses the boundary.
_DEFENSE_INDICATORS = (
    "check", "require", "verify", "validate", "assert", "guard", "onlyowner",
    "onlyrole", "nonreentrant", "reentrancyguard", "timelock", "delay",
    "staleness", "deviation", "bound", "cap", "limit", "whitelist", "allowlist",
    "pausable", "whennotpaused", "slippage", "deadline", "signature", "nonce",
    "access control", "modifier", "revert",
    # declarative defenses (validation names the control/attack it stops)
    "protect", "prevent", "mitigat", "enforce", "sanitiz", "restrict",
)


def _annotate_defenses(
    tree: AttackTreeNode,
    trust_boundaries: list[dict],
    risk_clusters: list[dict],
) -> None:
    """Mark leaf nodes as mitigated when a matching boundary defense exists, and
    record *which* boundary mitigates them (``mitigatedBy``) so shared defenses
    can be promoted to invariants downstream.

    Recurses into AND/OR sub-goals so leaves nested under a decomposed goal are
    annotated too.
    """
    # Match against the boundary's VALIDATION text only (not its name) — a
    # boundary named "Oracle Price Feed" shares words like oracle/price with an
    # oracle-manipulation leaf without defending it. The validation must also
    # read as an actual defense, not a bare description.
    boundary_defenses = [
        (b.get("name", ""), (b.get("validation", "") or "").lower())
        for b in trust_boundaries
        if isinstance(b, dict)
    ]

    for child in tree.children:
        if child.type == "LEAF":
            goal_words = {w for w in child.goal.lower().split() if len(w) > 3}
            best_name, best_hits = "", 0
            for name, validation in boundary_defenses:
                if not validation.strip() or not any(
                    ind in validation for ind in _DEFENSE_INDICATORS
                ):
                    continue
                hits = sum(1 for w in goal_words if w in validation)
                if hits > best_hits:
                    best_name, best_hits = name, hits
            if best_hits >= 2:
                child.mitigated = True
                child.mitigatedBy = best_name
        elif child.children:
            _annotate_defenses(child, trust_boundaries, risk_clusters)


def _build_boundary_tree(trust_boundaries: list[dict]) -> AttackTree | None:
    """Build an additional tree from trust boundaries that don't match templates."""
    unmatched: list[AttackTreeNode] = []
    for b in trust_boundaries:
        if not isinstance(b, dict):
            continue
        name = b.get("name", "")
        risk = b.get("riskLevel", "")
        if not name:
            continue
        feasibility = "high" if risk in ("high", "critical") else "medium" if risk == "medium" else "low"
        unmatched.append(_leaf(
            f"Exploit boundary: {name}",
            feasibility=feasibility,
        ))
    if not unmatched:
        return None
    root = _or("Exploit trust boundary violations", unmatched)
    _rollup_feasibility(root)
    return AttackTree(
        id="boundary-derived",
        protocolType="cross-cutting",
        root=root,
    )


def build_attack_trees(
    fingerprint: dict,
    existing_tm: dict,
    *,
    output_dir: Path | None = None,
    repo: Path | None = None,
) -> list[AttackTree]:
    """Build protocol-type-aware attack trees from fingerprint and threat model."""
    return _build_attack_trees(fingerprint, existing_tm, output_dir=output_dir, repo=repo)[0]


def _build_attack_trees(
    fingerprint: dict,
    existing_tm: dict,
    *,
    output_dir: Path | None = None,
    repo: Path | None = None,
) -> tuple[list[AttackTree], dict[str, JevResult]]:
    """The trees, and the per-leaf model answers (by goal) the hypotheses read."""
    trust_boundaries = existing_tm.get("trustBoundaries", [])
    risk_clusters = existing_tm.get("riskClusters", [])

    proto_types = _detect_protocol_types(fingerprint, trust_boundaries, risk_clusters)
    type_records: dict[str, dict] = {}
    evidence = _upstream_type_evidence(output_dir)
    if evidence:
        proto_types, type_records = _arbitrate_protocol_types(proto_types, evidence)
    _log(f"detected protocol types for attack trees: {proto_types or ['(none)']}")

    trees: list[AttackTree] = []

    for tree_id, (proto_type, template_root) in _PROTOCOL_TEMPLATES.items():
        if proto_type in proto_types:
            # Deep-copy the template via dataclass reconstruction
            import copy
            root = copy.deepcopy(template_root)
            _annotate_defenses(root, trust_boundaries, risk_clusters)
            trees.append(AttackTree(
                id=tree_id,
                protocolType=proto_type,
                root=root,
                jev={"protocolType": type_records[proto_type]}
                if proto_type in type_records else {},
            ))

    # Add boundary-derived tree
    boundary_tree = _build_boundary_tree(trust_boundaries)
    if boundary_tree:
        trees.append(boundary_tree)

    leaf_answers = _ask_leaf_answers(trees, trust_boundaries, fingerprint, repo, output_dir)
    if leaf_answers:
        _apply_leaf_answers(trees, trust_boundaries, leaf_answers)

    _log(f"built {len(trees)} attack trees")
    return trees, leaf_answers


# ── typed-decision model: one request per attack-tree leaf (#3770, #3775, #3778)
#
# Every leaf carried a feasibility fixed in its template (a prior about the
# protocol class, so two vaults with and without a virtual-shares guard rank
# the inflation leaf the same), was marked mitigated by word overlap with a
# boundary's text (which never reads code), and was tagged with a test
# strategy, weakest actor and profitability by keyword ladders (the #999
# flash-loan case was patched with a "twap" keyword). All of these are
# questions about one state: the leaf goal and the code its words point at.
# So each leaf is asked once, with every question, and the answers feed:
#
# * feasibility (Score) -> the leaf's ``feasibility`` above the bar; the
#   min/max rollup then runs unchanged over the scored leaves (#3770);
# * mitigated (Noul) + mitigatedBy (Choice) -> a template leaf's mitigation on
#   a clear yes or no; the ASP enumeration stays deterministic over the
#   annotated tree (#3775);
# * testStrategy / weakestActor / profitability (Choice) + flashLoanable
#   (Noul) -> the hypothesis derived from an unmitigated leaf (#3778).
#
# Each value the model set carries its record beside the template or keyword
# value; an answer below the bar changes nothing.

_FEASIBILITY_LEVELS: tuple[str, ...] = _FEASIBILITY_ORDER
_STRATEGIES: dict[str, str] = {
    "invariant-test": "a property over state that a fuzzer can assert",
    "symbolic": "circuit, constraint or proof soundness, checked symbolically",
    "fuzz": "a numeric or ordering edge that random inputs reach",
    "manual-review": "an authorisation or design question a person must read",
}
_ACTOR_CLASSES: dict[str, str] = {
    "anonymous-eoa": "any permissionless account",
    "mev-searcher": "controls transaction ordering around a victim",
    "malicious-lp": "holds a liquidity position and times entry or exit",
    "governance-proposer": "can create or vote on proposals",
    "malicious-dependency": "controls an oracle, bridge endpoint or other dependency",
    "colluding-sequencer/validator": "controls block production or ordering",
    "privileged-insider": "holds an admin, owner or keeper role",
}
_PROFITABILITY: dict[str, str] = {
    "profitable": "extracts value at about fee or gas cost",
    "capital-gated": "extracts value but needs capital held across blocks",
    "griefing": "moves no value to the attacker",
    "unknown": "no clear value or griefing outcome",
}
_NO_DEFENSE = "none"


def _leaf_questions(boundaries: list[dict]) -> dict:
    from audit_core.jev import Choice, Noul, Score

    qs: dict = {
        "feasibility": Score(
            "How feasible is this attack step against the code shown? Judge "
            "this code, not the protocol class: a guard present here makes it "
            "less feasible.", _FEASIBILITY_LEVELS),
        "mitigated": Noul(
            "Does the code shown mitigate this attack step (a guard that "
            "actually stops it is present), whatever the boundary text claims?"),
        "testStrategy": Choice.of(
            "Which Phase-5 technique would best confirm or refute this step?",
            _STRATEGIES),
        "weakestActor": Choice.of(
            "Which is the weakest actor class that can carry out this step?",
            _ACTOR_CLASSES),
        "profitability": Choice.of(
            "What does a rational attacker gain from this step?", _PROFITABILITY),
        "flashLoanable": Noul(
            "Can this step be executed within one flash-loan transaction, so "
            "any capital it needs can be borrowed and repaid atomically?"),
    }
    names = [str(b.get("name") or "") for b in boundaries if isinstance(b, dict) and b.get("name")]
    if names:
        opts = {n: str(next((b.get("validation") or "" for b in boundaries
                             if isinstance(b, dict) and b.get("name") == n), "")) or None
                for n in dict.fromkeys(names[:254])}
        opts[_NO_DEFENSE] = "no boundary's defence mitigates this step"
        qs["mitigatedBy"] = Choice.of(
            "Which trust boundary's defence mitigates this attack step?", opts)
    return qs


def _ask_leaf_answers(
    trees: list[AttackTree], boundaries: list, fingerprint: dict,
    repo: Path | None, output_dir: Path | None,
) -> dict[str, JevResult]:
    """``goal -> JevResult`` for every distinct leaf goal. Empty with the model off."""
    from audit_core import jev

    if repo is None or not trees or not jev.enabled():
        return {}
    from audit_core.phases.p2_threat_modeling import jev_p2

    bounds = [b for b in boundaries if isinstance(b, dict)]
    questions = _leaf_questions(bounds)
    facts = {k: fingerprint.get(k) for k in ("category", "ercsDetected", "upgradeModel",
                                              "compositionModel") if fingerprint.get(k)}
    boundary_view = [{k: b.get(k) for k in ("name", "validation")} for b in bounds[:40]]
    requests = []
    goals: list[str] = []
    for tree in trees:
        for leaf in _iter_leaves(tree.root):
            if leaf.goal in goals:
                continue
            refs = jev_p2.candidate_functions(repo, jev_p2.terms_of(leaf.goal))
            state = jev_p2.code_state(repo, refs, context={
                "leaf": leaf.goal, "protocolType": tree.protocolType,
                "facts": facts, "boundaries": boundary_view})
            requests.append((state, questions,
                             f"{jev_p2.THREAT_MODEL}#attackTrees.leaf[{leaf.goal}]"))
            goals.append(leaf.goal)
    results = jev_p2.session(output_dir).ask_many(requests)
    return {g: r for g, r in zip(goals, results, strict=True) if r}


def _apply_leaf_answers(
    trees: list[AttackTree], boundaries: list, answers: dict[str, JevResult],
) -> None:
    """Feasibility on every leaf, mitigation on template leaves; then re-roll."""
    from audit_core import jev
    from audit_core.phases.p2_threat_modeling import jev_p2

    names = {str(b.get("name")) for b in boundaries if isinstance(b, dict) and b.get("name")}
    for tree in trees:
        changed = False
        for leaf in _iter_leaves(tree.root):
            r = answers.get(leaf.goal)
            if r is None:
                continue
            rec: dict = {}
            a = r.get("feasibility")
            if a is not None:
                rec["feasibility"] = a.record(heuristicValue=leaf.feasibility)
                label = jev_p2.score_label(a, _FEASIBILITY_LEVELS)
                if label and label != leaf.feasibility:
                    leaf.feasibility = label
                    changed = True
            if tree.id != "boundary-derived":
                m = r.get("mitigated")
                if m is not None:
                    st = jev.noul_state(m)
                    rec["mitigated"] = m.record(heuristicValue=leaf.mitigated,
                                                heuristicMitigatedBy=leaf.mitigatedBy, state=st)
                    by = r.get("mitigatedBy")
                    if st == "yes":
                        leaf.mitigated = True
                        label = jev.choice_label(by)
                        if by is not None and label in names:
                            leaf.mitigatedBy = label
                            rec["mitigatedBy"] = by.record(heuristicValue=rec["mitigated"]["heuristicMitigatedBy"])
                    elif st == "no":
                        leaf.mitigated = False
                        leaf.mitigatedBy = ""
            leaf.jev = {**leaf.jev, **rec}
        if changed:
            _rollup_feasibility(tree.root)


# ── leaf → hypothesis / shared-defense → invariant derivation ────────────────
# Keyword → Phase-5 test strategy for an unmitigated leaf. First match wins;
# anything unmatched defaults to manual review.
_LEAF_STRATEGY_KEYWORDS: list[tuple[tuple[str, ...], str]] = [
    (("invariant", "supply", "conservation", "solvency", "accounting",
      "balance", "reserve"), "invariant-test"),
    (("circuit", "constraint", "proof", "under-constrained", "soundness",
      "nullifier"), "symbolic"),
    (("reentran", "rounding", "inflation", "slippage", "overflow", "sandwich",
      "manipulat", "price"), "fuzz"),
    (("auth", "access", "privileg", "admin", "owner", "upgrade", "initialize",
      "timelock", "require_auth"), "manual-review"),
]


def _leaf_test_strategy(goal: str) -> str:
    low = goal.lower()
    for keywords, strategy in _LEAF_STRATEGY_KEYWORDS:
        if any(k in low for k in keywords):
            return strategy
    return "manual-review"


# ── weakest-sufficient-actor + profitability tagging (docs 2.1.6 / 2.1.7) ────
# Every attack-tree leaf is tagged with the *weakest* external actor able to
# reach it (the weakest sufficient actor sets the severity floor — 2.1.7 §34)
# and a profitability verdict (``profit = value − cost`` — 2.1.7 §110). The
# leaf feasibility is then re-scored assuming flash-loanable capital, since
# flash loans collapse the "capital required" column to ~fee-only for atomic
# attacks (2.1.6 §173: "re-score any AND chain that assumed capital was a
# barrier"). Deterministic keyword heuristics, mirroring _leaf_test_strategy.

# Adversary classes (2.1.7 §34), matched strongest-signal-first. A goal that
# needs a position/role/ordering/dependency-control escalates to that class;
# everything else is reachable by the permissionless *anonymous EOA* — the
# baseline and *weakest* (highest-severity) actor.
_ACTOR_KEYWORDS: list[tuple[tuple[str, ...], str]] = [
    (("governance", "proposal", "propose", "quorum", "voting power", "vote ",
      "delegat"), "governance-proposer"),
    (("sequencer", "validator", "censor", "reorg", "prevrandao",
      "block.timestamp", "liveness", "withhold"), "colluding-sequencer/validator"),
    (("sandwich", "front-run", "frontrun", "front run", "back-run", "backrun",
      "mempool"), "mev-searcher"),
    (("oracle", "price feed", "external dependency", "bridge endpoint",
      "decimal mismatch"), "malicious-dependency"),
    # Needs a *position* + timing (2.1.7 class 2). First-deposit / donation /
    # price-skew stay ANONYMOUS (2.1.7 §44) — only position-timing escalates.
    (("liquidity provider", "jit", "epoch", "fee accrual", "loss socializ",
      "exit-before-loss", "exit before loss"), "malicious-lp"),
]
# Insider-only signals: an admin/owner/keeper role is *required*, so the weakest
# sufficient actor is a privileged insider — NOT the permissionless baseline.
# A "missing"/"unchecked" guard means anyone reaches it, so it stays anonymous.
_INSIDER_KEYWORDS: tuple[str, ...] = (
    "onlyowner", "only owner", "owner-only", "admin", "privileg", "keeper",
    "operator role", "require_auth", "governance role",
)
_MISSING_GUARD_KEYWORDS: tuple[str, ...] = (
    "missing", "no ", "unchecked", "without", "absent", "uninitialized",
    "un-initialized", "bypass",
)
_WEAKEST_ACTOR_DEFAULT = "anonymous-eoa"


def _weakest_actor(goal: str) -> str:
    """Weakest external actor class (2.1.7) that can reach *goal*.

    Permissionless goals default to the anonymous EOA (the baseline threat and
    the weakest/highest-severity actor); goals that genuinely require a
    position, role, adversarial ordering, or dependency-control escalate.
    """
    low = goal.lower()
    for keywords, actor in _ACTOR_KEYWORDS:
        if any(k in low for k in keywords):
            return actor
    if any(k in low for k in _INSIDER_KEYWORDS) and not any(
        n in low for n in _MISSING_GUARD_KEYWORDS
    ):
        return "privileged-insider"
    return _WEAKEST_ACTOR_DEFAULT


# Value-extraction vs griefing signals (2.1.7 §Economic modeling). A griefing
# goal moves no protocol value to the attacker, so profit ≤ 0 for a rational
# adversary even when the path is feasible.
_VALUE_KEYWORDS: tuple[str, ...] = (
    "drain", "steal", "seize", "mint", "inflation", "inflate", "over-borrow",
    "over borrow", "borrow-without", "borrow without", "double-spend",
    "double spend", "manipulat", "sandwich", "skew", "liquidat", "extract",
    "profit", "treasury", "fee", "skim", "arbitrage", "front-run", "frontrun",
    "back-run", "backrun", "rug", "underflow", "overflow", "donat",
)
_GRIEFING_KEYWORDS: tuple[str, ...] = (
    "dos", "denial of service", "grief", "freeze", "stuck", "brick", "stall",
    "censor", "cancel without", "revert",
)

# Capital-as-barrier: the leaf's feasibility assumes the attacker must front
# significant capital (2.1.6 §168 "Large, must be locked").
_CAPITAL_BARRIER_KEYWORDS: tuple[str, ...] = (
    "capital", "large", "majority", "quorum", "voting power", "acquire",
    "supply", "liquidity", "position size", "collateral", "stake", "borrow",
    "reserve", "tvl", "whale", "utilization",
)
# Capital held *across blocks* cannot be flash-borrowed — a snapshot / checkpoint
# / time-weight / lock forces the attacker to hold it, defeating atomic rental
# (2.1.6 §173, 2.1.7 §114). A "no snapshot"/"missing checkpoint" note re-opens it.
_CROSS_BLOCK_LOCK_KEYWORDS: tuple[str, ...] = (
    "snapshot", "checkpoint", "twap", "time-weight", "time weighted",
    "multi-block", "multi block", "cross-block", "cross block", "vote-escrow",
    "vote escrow", "staleness", "multiple blocks", "multiple epochs",
)
_NO_LOCK_KEYWORDS: tuple[str, ...] = (
    "no snapshot", "no checkpoint", "missing snapshot", "without snapshot",
    "missing checkpoint", "no lock",
)


def _capital_is_flash_loanable(goal_low: str) -> bool:
    """Whether a capital barrier in *goal_low* can be met with a flash loan.

    Flash loans are atomic, so they only substitute for capital in a single-tx
    attack. A snapshot / checkpoint / time-weighted / locked requirement forces
    the attacker to hold capital across blocks and defeats the flash loan —
    unless the goal notes that guard is absent (e.g. "no snapshot"). Absent any
    cross-block lock, atomic capital is flash-loanable by default (2.1.7 §114
    "Always re-evaluate assuming a flash loan").
    """
    if any(k in goal_low for k in _NO_LOCK_KEYWORDS):
        return True
    if any(k in goal_low for k in _CROSS_BLOCK_LOCK_KEYWORDS):
        return False
    return True


def _bump_feasibility(feasibility: str) -> str:
    """Raise *feasibility* one rank (low→medium→high); unknown/high unchanged."""
    rank = _FEASIBILITY_RANK.get(feasibility)
    if rank is None:
        return feasibility
    return _FEASIBILITY_ORDER[min(rank + 1, len(_FEASIBILITY_ORDER) - 1)]


def _leaf_profitability(
    goal: str, *, capital_barrier: bool, flash_loanable: bool
) -> str:
    """Profitability verdict for a leaf (2.1.7: ``profit = value − cost``).

    * ``profitable`` — extracts value at ~fee/gas cost (flash-loanable capital
      counts as ~zero cost).
    * ``capital-gated`` — extracts value but needs capital that a flash loan
      cannot supply (held across blocks); profitable only for a capital-rich
      actor.
    * ``griefing`` — no direct value extraction; profit ≤ 0 for a rational
      attacker.
    * ``unknown`` — no clear value or griefing signal.
    """
    low = goal.lower()
    if any(k in low for k in _VALUE_KEYWORDS):
        if capital_barrier and not flash_loanable:
            return "capital-gated"
        return "profitable"
    if any(k in low for k in _GRIEFING_KEYWORDS):
        return "griefing"
    return "unknown"


def _tag_leaf_hypothesis(
    leaf: AttackTreeNode, *, flash_loanable_answer: bool | None = None,
) -> tuple[str, str, str]:
    """Tag a leaf with (weakestActor, profitability, feasibility).

    Feasibility starts from the leaf's authored/rolled-up score and is re-scored
    upward when a capital-as-barrier leaf's capital is flash-loanable — the
    failure mode in #999: a low-feasibility leaf that assumed capital was the
    barrier is re-flagged when that capital can be flash-borrowed atomically.
    *flash_loanable_answer*, when the model answered it clearly, replaces the
    snapshot/twap keyword ladder that otherwise decides it. (#3778)
    """
    goal_low = leaf.goal.lower()
    capital_barrier = any(k in goal_low for k in _CAPITAL_BARRIER_KEYWORDS)
    if flash_loanable_answer is None:
        flash_loanable = capital_barrier and _capital_is_flash_loanable(goal_low)
    else:
        flash_loanable = capital_barrier and flash_loanable_answer

    feasibility = leaf.feasibility
    if flash_loanable and feasibility in _FEASIBILITY_RANK and feasibility != "high":
        # Capital column collapses to ~fee-only → the path is more feasible.
        feasibility = _bump_feasibility(feasibility)

    return (
        _weakest_actor(leaf.goal),
        _leaf_profitability(
            leaf.goal, capital_barrier=capital_barrier, flash_loanable=flash_loanable
        ),
        feasibility,
    )


def _iter_leaves(node: AttackTreeNode):
    """Yield every leaf (childless) node under *node*."""
    if not node.children:
        if node.goal:
            yield node
        return
    for child in node.children:
        yield from _iter_leaves(child)


def _answered_hypothesis(leaf: AttackTreeNode, cluster: str, result) -> Hypothesis:
    """The hypothesis for *leaf* with the model's answers folded in. (#3778)

    Each Choice replaces its keyword ladder only above the bar, and the
    flash-loan Noul replaces the snapshot/twap ladder only on a clear yes or
    no. The ladder values ride beside the answers as heuristicValue.
    """
    from audit_core import jev

    h_actor, h_profit, h_feas = _tag_leaf_hypothesis(leaf)
    h_strategy = _leaf_test_strategy(leaf.goal)
    rec: dict = {}
    flash = result.get("flashLoanable")
    flash_answer: bool | None = None
    if flash is not None:
        st = jev.noul_state(flash)
        if st != "unknown":
            flash_answer = st == "yes"
        goal_low = leaf.goal.lower()
        rec["flashLoanable"] = flash.record(
            state=st, heuristicValue=_capital_is_flash_loanable(goal_low))
    actor, profit, feas = (_tag_leaf_hypothesis(leaf, flash_loanable_answer=flash_answer)
                           if flash_answer is not None else (h_actor, h_profit, h_feas))
    strategy = h_strategy
    for name, vocab, current in (("testStrategy", _STRATEGIES, h_strategy),
                                 ("weakestActor", _ACTOR_CLASSES, h_actor),
                                 ("profitability", _PROFITABILITY, h_profit)):
        a = result.get(name)
        if a is None:
            continue
        rec[name] = a.record(heuristicValue=current)
        label = jev.choice_label(a)
        if label in vocab:
            if name == "testStrategy":
                strategy = label
            elif name == "weakestActor":
                actor = label
            else:
                profit = label
    return Hypothesis(hypothesis=leaf.goal, riskCluster=cluster, testStrategy=strategy,
                      weakestActor=actor, profitability=profit, feasibility=feas, jev=rec)


def derive_threat_hypotheses(
    trees: list[AttackTree], leaf_answers: dict[str, JevResult] | None = None,
) -> list[Hypothesis]:
    """Turn attack-tree structure into Phase-5-ready hypotheses.

    Implements the derivation documented in *2.1.6 attack-tree construction*:

    * every **unmitigated** leaf becomes a hypothesis to investigate, tagged
      with the tree's protocol type, a mapped test strategy, the **weakest
      sufficient actor** able to reach it, and a **profitability verdict** — and
      its feasibility is re-scored assuming flash-loanable capital (2.1.6/2.1.7);
    * a defense that mitigates **≥ 2** leaves is promoted to an
      ``invariant-test`` hypothesis — the property whose failure would reopen
      all the paths it currently closes.

    Deduped by hypothesis text; order is deterministic.
    """
    hypotheses: list[Hypothesis] = []
    seen: set[str] = set()
    defense_leaves: dict[str, list[str]] = {}

    for tree in trees:
        cluster = tree.protocolType or tree.id
        for leaf in _iter_leaves(tree.root):
            if leaf.mitigated:
                if leaf.mitigatedBy:
                    defense_leaves.setdefault(leaf.mitigatedBy, []).append(leaf.goal)
                continue
            key = leaf.goal.strip().lower()
            if key in seen:
                continue
            seen.add(key)
            answer = (leaf_answers or {}).get(leaf.goal)
            if answer is None:
                weakest_actor, profitability, feasibility = _tag_leaf_hypothesis(leaf)
                hypotheses.append(Hypothesis(
                    hypothesis=leaf.goal,
                    riskCluster=cluster,
                    testStrategy=_leaf_test_strategy(leaf.goal),
                    weakestActor=weakest_actor,
                    profitability=profitability,
                    feasibility=feasibility,
                ))
                continue
            hypotheses.append(_answered_hypothesis(leaf, cluster, answer))

    # Shared defense → invariant. Sorted for determinism. Dedup goals *before*
    # the >= 2 threshold so a single unique path mitigated twice (e.g. the same
    # leaf in two trees) does not spuriously promote to an invariant.
    for defense, leaves in sorted(defense_leaves.items()):
        unique_leaves = list(dict.fromkeys(leaves))
        if len(unique_leaves) < 2:
            continue
        text = (
            f"Invariant: defense '{defense}' must hold on every path "
            f"(mitigates: {'; '.join(unique_leaves)})"
        )
        key = text.strip().lower()
        if key in seen:
            continue
        seen.add(key)
        hypotheses.append(Hypothesis(
            hypothesis=text,
            riskCluster="defense-in-depth",
            testStrategy="invariant-test",
        ))

    return hypotheses


# ── orchestrator ────────────────────────────────────────────────────────────

def run_threat_tooling(
    repo: Path,
    scope: dict,
    existing_tm: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    fingerprint: dict | None = None,
) -> ThreatModel:
    """Phase 2.1.4 — threat modeling tooling.

    Runs available threat-modeling tools and collects their outputs.
    Risk clusters from automated tools are merged into the threat model.
    """
    _log("starting threat modeling tooling")

    tool_dir = output_dir / "threat-tools" if output_dir else repo / "threat-tools"
    tool_dir.mkdir(parents=True, exist_ok=True)

    fp = fingerprint or {}
    framework = (fp.get("framework") or "").lower()
    is_soroban = framework == "soroban"

    new_clusters: list[RiskCluster] = []
    tool_outputs: dict[str, str | None] = {}

    if not skip_tools:
        # Framework-agnostic: threat-model-as-code tools
        threagile_clusters = run_threagile(repo, tool_dir)
        new_clusters.extend(threagile_clusters)

        tool_outputs["pytm"] = run_pytm(repo, tool_dir)

        # AI-assisted STRIDE
        stride_clusters = run_stride_gpt(repo, tool_dir)
        new_clusters.extend(stride_clusters)

        if is_soroban:
            # Soroban-specific tools
            tool_outputs["cargo_fuzz"] = run_cargo_fuzz_check(repo, tool_dir)
            tool_outputs["proptest"] = run_proptest_check(repo, tool_dir)
            tool_outputs["cargo_audit"] = run_cargo_audit_check(repo, tool_dir)
            tool_outputs["stellar_cli"] = run_stellar_cli_check(repo, tool_dir)
        else:
            # Solidity-specific: executable property tools
            tool_outputs["scribble"] = run_scribble(repo, tool_dir)
            tool_outputs["echidna"] = run_echidna_config(repo, tool_dir)
            tool_outputs["certora"] = run_certora_check(repo, tool_dir)
            tool_outputs["foundry_invariants"] = run_foundry_invariant_check(repo, tool_dir)

            # Symbolic execution tools
            tool_outputs["horus"] = run_horus(repo, tool_dir)
            tool_outputs["halmos"] = run_halmos(repo, tool_dir)
            tool_outputs["kontrol"] = run_kontrol(repo, tool_dir)

            # Additional fuzzers
            tool_outputs["medusa"] = run_medusa_check(repo, tool_dir)
            tool_outputs["ityfuzz"] = run_ityfuzz_check(repo, tool_dir)
    else:
        _log("skip-tools: all external tools skipped")

    # Deterministic STRIDE-per-boundary matrix — offline, no stride-gpt binary
    # or LLM (doc 2.1.5).  Runs regardless of skip_tools so an offline default
    # run still yields STRIDE clusters and a promoted topBugClasses.
    stride_boundaries = existing_tm.get("trustBoundaries", []) if isinstance(existing_tm, dict) else []
    if not isinstance(stride_boundaries, list):
        stride_boundaries = []
    stride_matrix_clusters, stride_top_bug_classes = run_stride_matrix(
        stride_boundaries, repo=repo, output_dir=output_dir)
    new_clusters.extend(stride_matrix_clusters)

    # Merge clusters into existing. A cluster the model decided keeps its
    # record; the key is absent otherwise, so keyless bytes are unchanged.
    def _cluster_row(c: RiskCluster) -> dict:
        row: dict = {"name": c.name, "description": c.description,
               "risks": c.risks, "relatedBoundaries": c.relatedBoundaries}
        if c.jev:
            row["jev"] = c.jev
        return row

    existing_clusters = existing_tm.get("riskClusters", [])
    if isinstance(existing_clusters, list):
        merged_clusters = existing_clusters + [_cluster_row(c) for c in new_clusters]
    else:
        merged_clusters = [_cluster_row(c) for c in new_clusters]

    result = ThreatModel(riskClusters=merged_clusters)

    # Preserve existing fields. ``externalStateDependencies`` belongs here even
    # though 2.1.4 never computes it: 2.1.3 (environment-audit) is its only
    # producer, and omitting the key meant this fresh ThreatModel re-emitted the
    # dataclass default ``[]`` that both call sites' ``existing.copy();
    # update(to_dict())`` then wrote over 2.1.3's output — and 2.1.4 is the very
    # next canonical step. The shipped threat model claimed zero external state
    # dependencies, so boundary-analysis' external-state risk scoring and the
    # renderer's section both saw nothing and the oracle/sandwich surface
    # silently vanished. Matches the sibling producers' tuples (2.1.2 / 2.2 /
    # 2.3 / 2.4). (#2487)
    if existing_tm:
        for key in ("protocol", "date", "auditor", "trustBoundaries",
                     "environmentAssumptions", "externalStateDependencies",
                     "topBugClasses", "reviewQueue",
                     "traceSpecs", "flowSpecs", "specDriftFindings",
                     "privilegeMatrix", "hypotheses", "attackTrees", "notes"):
            val = existing_tm.get(key)
            if val is not None:
                setattr(result, key, val)

    # Promote recurring STRIDE elements into topBugClasses[] (doc 2.1.5),
    # merging with any classes carried over from 2.1.2 boundary analysis and
    # deduping by base bug-class name so an SWC-tagged 2.1.2 entry wins over a
    # bare STRIDE duplicate.
    if stride_top_bug_classes:
        existing_bcs = result.topBugClasses if isinstance(result.topBugClasses, list) else []
        seen = {_bug_class_name(bc) for bc in existing_bcs}
        # topBugClasses is serialised as dicts here (same as the carried-over
        # 2.1.2 entries above); route through an untyped list so the dict
        # entries are accepted.
        merged_bcs: list = list(existing_bcs)
        merged_bcs += [
            {"bugClass": bc.bugClass, "rationale": bc.rationale}
            for bc in stride_top_bug_classes
            if _bug_class_name(bc) not in seen
        ]
        result.topBugClasses = merged_bcs

    # Attack trees — build from fingerprint + accumulated threat model
    attack_trees, leaf_answers = _build_attack_trees(
        fp, result.to_dict(), output_dir=output_dir, repo=repo)
    if attack_trees:
        result.attackTrees = attack_trees

    # Derive Phase-5 hypotheses from tree structure (unmitigated leaves) and
    # promote shared defenses to invariants — deterministic, no LLM required.
    derived_count = 0
    derived_hypotheses = derive_threat_hypotheses(attack_trees, leaf_answers)
    if derived_hypotheses:
        existing_h = result.hypotheses if isinstance(result.hypotheses, list) else []
        seen_texts = {_hypothesis_text(h) for h in existing_h}
        fresh = [h for h in derived_hypotheses if _hypothesis_text(h) not in seen_texts]
        result.hypotheses = existing_h + fresh
        derived_count = len(fresh)
        _log(f"derived {derived_count} hypotheses from attack trees")

    # Summary
    active_tools = [k for k, v in tool_outputs.items() if v]
    lines = [
        "=== Phase 2.1.4: Threat Modeling Tooling ===",
        "",
        f"New risk clusters from tools: {len(new_clusters)}",
        f"STRIDE matrix clusters: {len(stride_matrix_clusters)}",
        f"STRIDE-promoted top bug classes: {len(stride_top_bug_classes)}",
        f"Attack trees generated: {len(attack_trees)}",
        f"Hypotheses derived from attack trees: {derived_count}",
        f"Active tools: {', '.join(active_tools) or '(none)'}",
        "",
    ]
    for k, v in tool_outputs.items():
        lines.append(f"  {k}: {v or '(not available)'}")
    save_raw(output_dir, "threat-tooling-summary", "\n".join(lines))

    _log("done")
    return result
