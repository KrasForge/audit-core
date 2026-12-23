"""
Phase 3.1.2 — Custom Pattern Matching

Selects and runs Semgrep custom rule sets and custom Slither detectors
based on fingerprint category, attack-surface dependencies, and
threat-model top bug classes.

→ appends ``runs[]`` and ``customRuleSets[]`` to ``static-analysis.json``
"""

from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path

from audit_core.models import (
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)
from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
    _as_dict,
    _as_str,
    _normalize_severity,
    _run_meta,
    _worst_result,
    normalize_check_id,
)
from audit_core.runner import (
    log,
    run,
    save_raw,
    semgrep_env,
    which,
)
from audit_core.slither_multiroot import sweep_slither

PHASE = "3.1.2"


# ── SARIF parsing (shared) ────────────────────────────────────────────────

_SARIF_LEVEL_MAP: dict[str, str] = {
    "error": "High",
    "warning": "Medium",
    "note": "Low",
    "none": "Informational",
}


def _as_list(value: object) -> list:
    """Coerce a value to a list, treating ``null``/non-list as empty.

    The array counterpart of ``_as_dict``: ``dict.get(k, [])`` only substitutes
    its default when the *key is absent*, so an explicit ``"runs": null`` (or a
    scalar where SARIF specifies an array) reached ``for … in None`` and raised
    out of the parser instead of degrading to zero findings. (#2735)
    """
    return value if isinstance(value, list) else []


def _sarif_rules(sarif_run: dict) -> list[dict]:
    """Rule metadata from the driver and any extension tool components."""
    tool = _as_dict(sarif_run.get("tool"))
    rules = [
        r for r in _as_list(_as_dict(tool.get("driver")).get("rules"))
        if isinstance(r, dict)
    ]
    for ext in _as_list(tool.get("extensions")):
        rules.extend(
            r for r in _as_list(_as_dict(ext).get("rules"))
            if isinstance(r, dict)
        )
    return rules


def _severity_from_score(props: object) -> str | None:
    """Map a SARIF ``security-severity`` (CVSS-like 0-10) to a severity band."""
    props = _as_dict(props)
    if not props:
        return None
    raw = props.get("security-severity")
    if raw is None:
        return None
    try:
        score = float(raw)
    except (TypeError, ValueError):
        return None
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0:
        return "Low"
    return "Informational"


def parse_sarif(raw: str) -> list[StaticAnalysisFinding]:
    """Parse a SARIF JSON string into findings.

    Each result's rule is resolved by ``ruleId`` or ``ruleIndex``, and its severity
    from the result ``level``, else the rule's ``defaultConfiguration.level``, else
    the ``security-severity`` property. CodeQL routinely omits the result level and
    encodes severity in ``security-severity``, and references rules by index. (#1029)

    Every level is coerced through ``_as_dict``/``_as_list``/``_as_str``: the
    parser previously guarded only ``json.loads`` and then assumed each nested
    level was a dict/list, so valid JSON that is not an object — or a report with
    an explicit null ``runs``/``tool``/``results``/``physicalLocation``/``region``
    — raised out of the parser and took the whole phase down, unlike the two
    sibling parsers in this module. Malformed input degrades to zero findings.
    (#2735)
    """
    findings: list[StaticAnalysisFinding] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return findings

    if not isinstance(data, dict):
        return findings

    for sarif_run in _as_list(data.get("runs")):
        sarif_run = _as_dict(sarif_run)
        tool_name = _as_str(
            _as_dict(_as_dict(sarif_run.get("tool")).get("driver")).get("name")
        )
        rules = _sarif_rules(sarif_run)
        for result in _as_list(sarif_run.get("results")):
            result = _as_dict(result)
            rule_id = _as_str(result.get("ruleId"))
            idx = result.get("ruleIndex")
            rule: dict = {}
            if isinstance(idx, int) and 0 <= idx < len(rules):
                rule = rules[idx] or {}
            elif rule_id:
                rule = next((r for r in rules if r.get("id") == rule_id), {}) or {}
            if not rule_id:
                rule_id = _as_str(rule.get("id")) or _as_str(rule.get("name"))

            # Severity: result level, else rule default level, else security-severity.
            level = _as_str(result.get("level"))
            dc_level = _as_str(_as_dict(rule.get("defaultConfiguration")).get("level"))
            severity = _SARIF_LEVEL_MAP.get(level) if level else None
            if severity is None:
                severity = _SARIF_LEVEL_MAP.get(dc_level) if dc_level else None
            if severity is None:
                severity = (_severity_from_score(rule.get("properties"))
                            or _severity_from_score(result.get("properties")))
            if severity is None:
                severity = "Medium"
            # #1030 traceability: retain the native SARIF level label (result
            # level, else the rule's default). Score-only results have no label.
            raw_sev = level or dc_level

            message = _as_str(_as_dict(result.get("message")).get("text"))
            file_path = ""
            line_no = 0
            locations = _as_list(result.get("locations"))
            if locations:
                phys = _as_dict(_as_dict(locations[0]).get("physicalLocation"))
                file_path = _as_str(_as_dict(phys.get("artifactLocation")).get("uri"))
                start = _as_dict(phys.get("region")).get("startLine", 0)
                line_no = start if isinstance(start, int) else 0
            findings.append(StaticAnalysisFinding(
                detector=rule_id or tool_name,
                severity=severity,
                rawSeverity=raw_sev,
                file=file_path,
                line=line_no,
                description=message[:500],
                confidence="",
            ))

    return findings

# ── rule-category activation mapping ──────────────────────────────────────

#: Maps fingerprint categories / dependency types / bug classes to
#: Semgrep rule sub-directories under ``$SEMGREP_RULES_DIR/solidity/``.
CATEGORY_TRIGGERS: dict[str, set[str]] = {
    "oracle": {
        # fingerprint.category
        "oracle", "lending", "perp", "derivatives", "yield",
        # dependency types
        "chainlink", "pyth", "band", "api3", "tellor",
        # bug classes
        "oracle-manipulation", "price-manipulation", "stale-price",
    },
    "erc4626": {
        "vault", "erc4626", "yield", "yield-aggregator",
        "first-depositor", "inflation-attack",
    },
    "bridge": {
        "bridge", "cross-chain", "layerzero", "wormhole", "axelar",
        "hyperlane", "ccip",
        "cross-chain-replay", "message-replay",
        "relay", "relayer", "token-bridge", "rate-limit",
        "daily-limit", "withdrawal-limit", "lock-and-mint",
        "burn-and-release",
    },
    "signature": {
        "permit", "meta-tx", "gasless", "eip712", "eip2612",
        "signature-replay", "signature-malleability", "ecrecover",
    },
    "zk": {
        "zk", "zk-snark", "zk-stark", "plonk", "groth16", "circom",
        "noir", "halo2",
        "under-constrained", "fiat-shamir",
    },
    "defi-math": {
        "amm", "dex", "lending", "yield", "staking",
        "rounding", "precision-loss", "first-depositor",
    },
    "mev-ordering": {
        # fingerprint.category / tags
        "mev", "mev-ordering", "amm", "dex", "router", "swap",
        # dependency types
        "uniswap", "uniswap-v2", "uniswap-v3", "sushiswap", "1inch",
        # bug classes / families
        "front-running", "frontrunning", "sandwich", "slippage",
        "missing-slippage", "unprotected-deadline", "deadline", "ordering",
    },
    "evm-edge": {
        "proxy", "upgradeable", "diamond", "transient-storage",
        "storage-collision", "encodepacked",
    },
    "token": {
        "erc20", "erc721", "erc1155", "fee-on-transfer", "rebasing",
        "merkle", "airdrop",
    },
    "access-control": {
        "access-control", "rbac", "ownable", "initializer",
        "uninitialized-proxy", "tx-origin",
    },
    "cross-chain": {
        "bridge", "cross-chain", "layerzero", "wormhole", "axelar",
        "hyperlane", "ccip",
        "nonce-reuse", "gas-limit-manipulation",
    },
    "dos-griefing": {
        "dos", "griefing", "gas-griefing", "block-stuffing",
        "unbounded-loop", "return-bomb", "oog",
        "dos-griefing", "liveness",
    },
    "flash-loan": {
        "flash-loan", "flashloan", "flash", "flash-mint",
        "aave", "dydx", "balancer",
        "flash-loan-manipulation", "callback",
    },
    "read-only-reentrancy": {
        "read-only-reentrancy", "view-reentrancy",
        "cross-contract-reentrancy", "cross-function-reentrancy",
        "reentrancy",
    },
    "accumulation": {
        "accumulation", "fee-accumulation", "rounding-accumulation",
        "donation-attack", "interest-accumulation",
        "dust", "precision-loss",
    },
    "metamorphic": {
        "metamorphic", "create2", "selfdestruct-redeploy",
        "deterministic-deploy", "create2-redeploy",
        "code-replacement",
    },
    "accounting": {
        "lending", "vault", "staking", "yield", "amm", "dex",
        "liquidation", "auction", "bond", "proxy",
        "one-sided-accounting", "mint-burn-mismatch", "counter-desync",
        "accounting-divergence",
    },
    "emergency": {
        "emergency", "pause", "guardian", "timelock",
        "emergency-withdrawal", "emergency-shutdown",
        "dual-path-conflict", "ghost-entry",
    },
}

#: Maps activated categories → slither-audit-core plugin detector names.
#: These run automatically when the category is activated AND the plugin
#: is installed.  Add new detectors here as they are written.
CATEGORY_SLITHER_DETECTORS: dict[str, list[str]] = {
    "emergency": ["audit-core-dual-path-conflict"],
    "bridge": ["audit-core-sliding-window-rate-limit"],
    "read-only-reentrancy": ["audit-core-read-only-reentrancy"],
    "accumulation": ["audit-core-unsynced-accumulator"],
    "flash-loan": ["audit-core-callback-auth"],
}


# ── cross-source finding identity (#1935 dedup) ────────────────────────────
#
# A semgrep rule / custom-slither detector and its offline Python ``*_scan``
# pass frequently flag the *same* bug at the *same* site. Once both fold into
# ``static-analysis.json`` they double-emit, and triage/severity then count one
# root cause several times. The cross-source dedup in ``triage_workflow`` keys on
# ``(file, line-window, canonical-shape)``; this map resolves a detector's raw
# name — a semgrep ``check_id`` or a slither ``ARGUMENT`` — onto the canonical
# *shape* string the Python floor already uses, so the two collapse. A detector
# whose raw name is already the shape (the Python floor, and the semgrep rules
# whose ``id`` equals their ``metadata.shape``) needs no entry: it maps to
# itself. Bug-class is deliberately NOT the key — class ``11.1`` alone covers
# three unrelated bugs, so only the finer shape is safe to merge on.
CROSS_SOURCE_SHAPE: dict[str, str] = {
    # ── mev-ordering semgrep rule-ids → mev_scan shapes ──
    "mev-missing-slippage-literal-zero": "missing-slippage",
    "mev-unprotected-deadline": "unprotected-deadline",
    # ── dos-griefing semgrep → dos_scan ──
    "dos-external-call-in-loop": "call-in-loop",
    # ── access-control input-validation semgrep → validation_scan ──
    # The constructor variant carries a distinct id but the same floor shape.
    "missing-zero-address-check-constructor": "missing-zero-address-check",
    # ── bridge crosschain semgrep rule-ids → bridge_scan shapes ──
    "crosschain-receive-untrusted-remote": "untrusted-remote",
    "crosschain-blocking-receive-no-isolation": "blocking-receive",
    "layerzero-v2-unverified-peer": "layerzero-unverified-peer",
    "ccip-unverified-source": "ccip-unverified-source",
    "wormhole-unverified-emitter": "wormhole-unverified-emitter",
    "wormhole-vaa-replay": "wormhole-vaa-replay",
    "hyperlane-unverified-origin": "hyperlane-unverified-origin",
    # ── shipped signature-chain-binding rule-ids → signature_replay ──
    "ecdsa-missing-chainid-in-hash": "missing-chainid",
    "ecrecover-missing-chainid-in-hash": "missing-chainid",
    "ecdsa-encodepacked-missing-chainid": "missing-chainid",
    # ── shipped replay-no-nonce-tracking rule-ids → signature_replay ──
    "bridge-receive-no-nonce-write": "missing-nonce",
    "bridge-receive-no-bytes32-nonce-write": "missing-nonce",
    # ── custom-slither ARGUMENTs → Python-floor shape family ──
    # A slither detector tags every finding with its ARGUMENT, so a multi-shape
    # detector maps to one family; the sibling Python shapes map to the same
    # family so the compile-gated slither finding collapses onto the floor.
    "audit-core-read-only-reentrancy": "read-only-reentrancy",
    "audit-core-callback-auth": "callback-auth",
    "unauthenticated-callback": "callback-auth",
    "unverified-flashloan-initiator": "callback-auth",
    "audit-core-unsynced-accumulator": "unsynced-accumulator",
    "unsynced-reward-accrual": "unsynced-accumulator",
    "unsynced-interest-accrual": "unsynced-accumulator",
    "unsynced-reward-claim": "unsynced-accumulator",
}

#: Which source layer wins when a cross-source pair collapses, keyed by
#: canonical shape. Default is the offline Python floor (always present, richest
#: metadata). The compile-gated dataflow shapes prefer the slither complement —
#: it reasons over a real CFG / call graph, so when the target *does* compile its
#: verdict is the sounder one. Shapes absent here fall back to ``"floor"``.
CROSS_SOURCE_AUTHORITY: dict[str, str] = {
    "read-only-reentrancy": "complement",
    "callback-auth": "complement",
    "unsynced-accumulator": "complement",
}


def canonical_shape(detector: str) -> str:
    """Resolve a detector / semgrep rule-id / slither ARGUMENT to its shape.

    Returns the canonical Python-floor shape when the raw name is a known
    cross-source complement, else the raw name unchanged (Python-floor detectors
    and semgrep rules whose id already equals their shape are their own shape).
    """
    return CROSS_SOURCE_SHAPE.get(detector, detector)


def cross_source_authority(shape: str) -> str:
    """Return ``"floor"`` or ``"complement"`` — the winning layer for *shape*."""
    return CROSS_SOURCE_AUTHORITY.get(shape, "floor")

#: Default semgrep rules base directory.
DEFAULT_SEMGREP_RULES_DIR = os.path.expanduser("~/semgrep-rules")

#: Bundled rules shipped with the package (fallback).
_BUNDLED_SEMGREP_RULES_DIR = Path(__file__).resolve().parents[4] / "semgrep-rules"

def _slither_plugin_installed() -> bool:
    """Return True if slither-audit-core plugin is importable."""
    try:
        import slither_audit_core  # noqa: F401
        return True
    except Exception:
        return False


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── activation logic ──────────────────────────────────────────────────────

def _collect_tokens(
    fingerprint: dict,
    attack_surface: dict,
    threat_model: dict,
) -> set[str]:
    """Collect all activation tokens from input artefacts (lowercased)."""
    tokens: set[str] = set()

    # fingerprint.category — `surface_scan` is its only producer and emits
    # compound bucket names joined with ", " ("amm-dex", "amm-dex, lending-cdp"),
    # while CATEGORY_TRIGGERS holds the bare atoms its own comments annotate as
    # `# fingerprint.category` ("amm", "dex", "vault", "lending", "bridge").
    # Adding the whole string as one token meant NO surface_scan category value
    # could ever activate a rule category — the entire category routing axis was
    # dead. Split on ", " and on "-" so both the compound name and its atoms are
    # available. (#2939)
    cat = fingerprint.get("category", "")
    if isinstance(cat, str) and cat:
        for raw_bucket in cat.lower().split(","):
            bucket = raw_bucket.strip()
            if not bucket:
                continue
            tokens.add(bucket)
            tokens.update(part for part in bucket.split("-") if part)

    # fingerprint.ercsDetected
    for erc in fingerprint.get("ercsDetected", []):
        if isinstance(erc, str):
            tokens.add(erc.lower())

    # fingerprint.upgradeModel
    um = fingerprint.get("upgradeModel", "")
    if um:
        tokens.add(um.lower())

    # attack-surface dependencies
    for dep in attack_surface.get("dependencies", []):
        dep_type = dep.get("type", "")
        if dep_type:
            tokens.add(dep_type.lower())
        for bf in dep.get("bugFamilies", []):
            if isinstance(bf, str):
                tokens.add(bf.lower())
        # activatedBugFamilies (spec uses this name)
        for bf in dep.get("activatedBugFamilies", []):
            if isinstance(bf, str):
                tokens.add(bf.lower())

    # threat-model topBugClasses
    for bc in threat_model.get("topBugClasses", []):
        if isinstance(bc, dict):
            name = bc.get("bugClass", bc.get("name", ""))
        else:
            name = str(bc)
        if name:
            tokens.add(name.lower())

    return tokens


def select_rule_categories(
    fingerprint: dict,
    attack_surface: dict,
    threat_model: dict,
) -> list[dict]:
    """Determine which custom rule categories to activate.

    Returns a list of ``{"category": str, "reason": str}`` dicts.
    """
    tokens = _collect_tokens(fingerprint, attack_surface, threat_model)
    activated: list[dict] = []

    for category, triggers in sorted(CATEGORY_TRIGGERS.items()):
        hit = tokens & triggers
        if hit:
            activated.append({
                "category": category,
                "reason": f"matched tokens: {', '.join(sorted(hit))}",
            })

    return activated


def _typed_rule_categories(
    activated: list[dict],
    fingerprint: dict,
    attack_surface: dict,
    threat_model: dict,
    output_dir: Path | None,
) -> tuple[list[dict], dict]:
    """Row 3.2: arbitrate the activated set with p1's protocol-category answers.

    The answers are p1's (row 1.2), read from the run's decision record, so
    this asks nothing. Off, or with no answer on record, the token
    intersection stands unchanged and no ``jev`` block is written. (#3740)
    """
    from audit_core import jev

    if not jev.enabled() or output_dir is None:
        return activated, {}
    from audit_core.phases.p3_automated_triage.jev_p3 import (
        arbitrate_rule_categories,
        category_evidence,
    )

    evidence = category_evidence(output_dir)
    if not evidence:
        return activated, {}
    tokens = _collect_tokens(fingerprint, attack_surface, threat_model)
    other = _collect_tokens({**fingerprint, "category": ""}, attack_surface, threat_model)
    category_only = {
        cat for cat, triggers in CATEGORY_TRIGGERS.items()
        if (tokens & triggers) and not (other & triggers)
    }
    chosen, records = arbitrate_rule_categories(
        activated, evidence, category_only=category_only)
    return chosen, ({"ruleCategories": records} if records else {})


# ── semgrep custom runner ─────────────────────────────────────────────────

def _parse_semgrep_json(raw: str) -> list[StaticAnalysisFinding]:
    """Parse semgrep ``--json`` output into findings."""
    findings: list[StaticAnalysisFinding] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return findings

    if not isinstance(data, dict):
        return findings

    for r in data.get("results") or []:
        if not isinstance(r, dict):
            continue
        extra = _as_dict(r.get("extra"))
        raw_sev = extra.get("severity", "")
        findings.append(StaticAnalysisFinding(
            detector=normalize_check_id(r.get("check_id")),
            severity=_normalize_severity("semgrep", raw_sev),
            rawSeverity=raw_sev,
            file=r.get("path", ""),
            line=_as_dict(r.get("start")).get("line", 0),
            description=_as_str(extra.get("message"))[:500],
            confidence="",
        ))
    return findings


def run_semgrep_category(
    repo: Path,
    category: str,
    rules_dir: Path,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run semgrep with a specific rule category directory."""
    config_path = rules_dir / "solidity" / category
    # `semgrep … .` walks the whole tree, and nothing told it what the tree
    # contains. It re-scanned p1's own flattened `.sol` copies under
    # `audit-output/` and produced 708 duplicate findings -- 21% of the phase's
    # raw output -- anchored to paths that do not exist in the repository. 556
    # came from one 7-line import-only shim, because flattening had inlined the
    # whole Balancer Vault into it. Excluded from `sol_scope`, so this is not a
    # fourth hand-maintained list. (#3478)
    from audit_core.sol_scope import analyzer_exclude_dirs

    cmd = ["semgrep", "--config", str(config_path), "--json"]
    for directory in analyzer_exclude_dirs():
        cmd += ["--exclude", directory]
    cmd.append(".")

    _log(f"semgrep --config {config_path}")
    result = run(cmd, cwd=repo, env=semgrep_env())

    combined = (result.stdout or "") + "\n" + (result.stderr or "")
    save_raw(output_dir, f"semgrep-custom-{category}", combined)

    findings = _parse_semgrep_json(result.stdout)
    _log(f"semgrep/{category}: {len(findings)} findings")

    return StaticAnalysisRun(
        # A failed semgrep (unloadable rule dir, bad config, crash) used to be
        # recorded with the default `status="ok", returnCode=None`, i.e. as a
        # clean 0-finding run — so `triage_workflow._static_analysis_degraded`
        # read a custom-rule pass that never ran as non-degraded. `parsed_ok`
        # keeps semgrep's "issues found" non-zero exit from being filed as a
        # tool failure. (#2580, #2599)
        **_run_meta(result, parsed_ok=bool(findings)),
        tool=f"semgrep-custom/{category}",
        command=" ".join(cmd),
        pathFilters=[],
        findings=findings,
    )


# ── custom slither detectors ──────────────────────────────────────────────

def _parse_slither_json(raw: str) -> list[StaticAnalysisFinding]:
    """Parse slither JSON output into findings."""
    findings: list[StaticAnalysisFinding] = []
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return findings

    if isinstance(data, dict):
        detectors = _as_dict(data.get("results")).get("detectors") or []
    elif isinstance(data, list):
        detectors = data
    else:
        return findings

    for det in detectors:
        if not isinstance(det, dict):
            continue
        desc = _as_str(det.get("description")).strip()
        elements = det.get("elements") or []
        src_file = ""
        src_line = 0
        if elements:
            src_map = _as_dict(elements[0].get("source_mapping") if isinstance(elements[0], dict) else None)
            src_file = src_map.get("filename_relative", "")
            lines = src_map.get("lines") or []
            if lines:
                src_line = lines[0]
        raw_sev = det.get("impact", "")
        findings.append(StaticAnalysisFinding(
            detector=det.get("check", ""),
            severity=_normalize_severity("slither", raw_sev),
            rawSeverity=raw_sev,
            file=src_file,
            line=src_line,
            description=desc[:500],
            confidence=det.get("confidence", ""),
        ))
    return findings


def run_slither_custom_detector(
    repo: Path,
    detector_name: str,
    *,
    output_dir: Path | None = None,
) -> StaticAnalysisRun:
    """Run ``slither --detect <detector>`` over EVERY Solidity project root.

    Once per root, not once per repo. `slither .` with cwd=repo is a single
    compilation unit and a staged multi-project target has none: on the 26-root
    explorer-export target that reported this, crytic-compile found no build
    system at the repo root, slither logged `. analyzed (0 contracts)` and every
    activated custom detector recorded 0 findings — which folds into
    `static-analysis.json` and reads there as coverage. The general slither run
    one module over already grew this fix (#3729/#3701); this call site is the
    same defect in the detector-by-detector path. (#3774)
    """
    args = ["--detect", detector_name, "--no-fail"]
    _log(f"slither --detect {detector_name} (per project root)")
    raw_name = f"slither-custom-{detector_name}"
    sweep = sweep_slither(
        repo, args, output_dir=output_dir, json_raw_name=raw_name,
    )

    findings: list[StaticAnalysisFinding] = []
    seen: set[tuple[str, str, int, str]] = set()
    worst: object = None
    for unit in sweep.units:
        worst = _worst_result(worst, unit)
        for f in _parse_slither_json(unit.jsonText):
            # slither reports the path relative to the root it ran from, and
            # `contracts/core/Vault.sol` names a different file in each of 26
            # roots — anchor before deduping or the key collides across trees.
            f.file = unit.anchor(f.file)
            key = (f.detector, f.file, f.line, f.description[:120])
            if key in seen:
                continue
            seen.add(key)
            findings.append(f)
    _log(f"slither/{detector_name}: {len(findings)} findings")

    if not sweep.produced:
        # No unit analysed a contract, so the detector NEVER RAN. Graded off
        # the worst ATTEMPT rather than off `worst` (which is None here,
        # because no unit produced anything, and `_run_meta(None)` grades that
        # "ok" — a clean row over an empty sweep, the exact shape this defect
        # consists of). The attempt carries the real stderr, so "solc not
        # found" still reaches `error` instead of being replaced by a generic
        # coverage sentence. (#2580, #3311, #3774)
        failed = sweep.worstAttempt
        row = StaticAnalysisRun(
            **_run_meta(failed, raw_name=raw_name),
            tool=f"slither-custom/{detector_name}",
            command=" ".join(["slither", "<project root>", *args]),
            pathFilters=[],
            findings=[],
        )
        row.status = "error"
        if not row.error:
            row.error = (
                f"slither --detect {detector_name} analysed no contract in any "
                f"project root, so the detector did not run. This is UNKNOWN, "
                f"not clean."
            )
        row.coverageLimitation = sweep.coverageLimitation
        return row

    run_row = StaticAnalysisRun(
        # Same as the semgrep wrapper: a target that will not compile exits
        # non-zero with no JSON, and that must not be recorded as a clean run.
        # (#2580, #2599)
        **_run_meta(worst, parsed_ok=bool(findings), raw_name=raw_name),
        tool=f"slither-custom/{detector_name}",
        command=" ".join(["slither", "<project root>", *args]),
        pathFilters=[],
        findings=findings,
    )
    if sweep.coverageLimitation:
        run_row.coverageLimitation = sweep.coverageLimitation
    return run_row


# ── orchestrator ──────────────────────────────────────────────────────────

# ── CodeQL ────────────────────────────────────────────────────────────────


@lru_cache(maxsize=1)
def _codeql_languages() -> frozenset[str]:
    """Extractor languages this host's CodeQL can build a database for."""
    if not which("codeql"):
        return frozenset()
    proc = run(["codeql", "resolve", "languages"], cwd=Path.home(), timeout=120)
    if proc.returncode != 0:
        return frozenset()
    # Each line is "<language> (<path>)".
    return frozenset(
        line.split(None, 1)[0]
        for line in (proc.stdout or "").splitlines()
        if line.strip()
    )


def run_codeql(
    repo: Path,
    *,
    output_dir: Path | None = None,
    query_suite: str = "codeql/solidity-queries",
) -> StaticAnalysisRun:
    """Run CodeQL analysis and parse SARIF output."""
    db_dir = repo / "codeql-db"
    sarif_path = repo / "codeql-results.sarif"

    # CodeQL ships no Solidity extractor, and there is no supported one to
    # install — ``database create --language=solidity`` therefore always fails
    # with "There's no CodeQL extractor named 'solidity' installed". Recording
    # that as an *error* put a permanently inapplicable tool in the same bucket
    # as an analyzer that broke on this target, inflating the failure count the
    # coverage verdict reports and sending the reader after a fix that does not
    # exist. Absent capability is a skip, not a failure. (#3311)
    if "solidity" not in _codeql_languages():
        _log("codeql has no solidity extractor, skipping")
        return StaticAnalysisRun(
            returnCode=None,
            status="skipped",
            # `skippedReason`, not `error`. A permanently-inapplicable tool that
            # filled BOTH fields graded its parent `custom_pattern_matching`
            # errored on every run, forever, because the closure check read the
            # error text without consulting the status. `status` carries #2580's
            # contract on its own. (#3650)
            skippedReason="CodeQL has no Solidity extractor (no supported one "
                          "exists), so it cannot analyse this target",
            tool="codeql",
            command="codeql database create --language=solidity",
            pathFilters=[],
            findings=[],
        )

    # Create database
    _log("codeql database create")
    create_cmd = [
        "codeql", "database", "create", str(db_dir),
        "--language=solidity", f"--source-root={repo}",
        "--overwrite",
    ]
    result = run(create_cmd, cwd=repo, timeout=600)
    save_raw(output_dir, "codeql-create", (result.stdout or "") + "\n" + (result.stderr or ""))

    if result.returncode != 0:
        _log(f"codeql database create failed (exit {result.returncode})")
        # The failure was detected and then thrown away: the emitted run carried
        # the defaults `status="ok", returnCode=None`, so downstream triage saw a
        # clean 0-finding CodeQL pass instead of a degraded one. (#2580, #2599)
        return StaticAnalysisRun(
            **_run_meta(result),
            tool="codeql", command=" ".join(create_cmd), pathFilters=[], findings=[],
        )

    # Analyze. A query suite/pack is REQUIRED — without it `database analyze`
    # errors ("no queries") and writes no SARIF, which would otherwise be recorded
    # as a clean 0-finding run. The analyze return code is checked too. (#1028)
    _log("codeql database analyze")
    analyze_cmd = [
        "codeql", "database", "analyze", str(db_dir),
        query_suite,
        "--format=sarif-latest",
        f"--output={sarif_path}",
    ]
    result = run(analyze_cmd, cwd=repo, timeout=600)
    save_raw(output_dir, "codeql-analyze", (result.stdout or "") + "\n" + (result.stderr or ""))

    if result.returncode != 0:
        _log(f"codeql database analyze failed (exit {result.returncode})")
        return StaticAnalysisRun(
            **_run_meta(result),
            tool="codeql", command=" ".join(analyze_cmd), pathFilters=[], findings=[],
        )

    findings: list[StaticAnalysisFinding] = []
    meta = _run_meta(result)
    if sarif_path.is_file():
        raw = sarif_path.read_text()
        save_raw(output_dir, "codeql-sarif", raw)
        findings = parse_sarif(raw)
    else:
        # Empty ≠ clean: a zero-exit analyze that wrote no SARIF examined
        # nothing, so the run must not report `status="ok"` with 0 findings.
        # (#2580)
        _log(f"codeql analyze wrote no SARIF at {sarif_path}")
        meta = {**meta, "status": "error", "error": "analyze produced no SARIF"}

    _log(f"codeql: {len(findings)} findings")

    return StaticAnalysisRun(
        **meta,
        tool="codeql",
        command=" ".join(analyze_cmd),
        pathFilters=[],
        findings=findings,
    )

def run_custom_pattern_matching(
    repo: Path,
    fingerprint: dict,
    attack_surface: dict,
    threat_model: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    semgrep_rules_dir: str | None = None,
    custom_slither_detectors: list[str] | None = None,
) -> StaticAnalysis:
    """Phase 3.1.2 — run custom pattern matching.

    Selects rule categories based on fingerprint/attack-surface/threat-model,
    runs semgrep with category-specific configs and optional custom slither
    detectors, returns a :class:`StaticAnalysis` with appended runs.
    """
    _log("starting custom pattern matching")

    # ── select categories ───────────────────────────────────────────────
    activated = select_rule_categories(fingerprint, attack_surface, threat_model)
    jev_block: dict = {}
    activated, jev_block = _typed_rule_categories(
        activated, fingerprint, attack_surface, threat_model, output_dir)
    _log(f"activated categories: {len(activated)}")

    runs: list[StaticAnalysisRun] = []
    custom_rule_sets: list[str] = [a["category"] for a in activated]

    # ── build notes ─────────────────────────────────────────────────────
    note_parts: list[str] = []
    for a in activated:
        note_parts.append(f"{a['category']}: {a['reason']}")
    notes = "; ".join(note_parts) if note_parts else "no custom categories activated"

    if skip_tools:
        _log("skip_tools=True, skipping all external tools")
        return StaticAnalysis(
            runs=runs,
            customRuleSets=custom_rule_sets,
            notes=notes,
            jev=jev_block,
        )

    # ── resolve rules dir ───────────────────────────────────────────────
    if semgrep_rules_dir:
        rules_dir = Path(semgrep_rules_dir)
    elif Path(DEFAULT_SEMGREP_RULES_DIR).is_dir():
        rules_dir = Path(DEFAULT_SEMGREP_RULES_DIR)
    elif _BUNDLED_SEMGREP_RULES_DIR.is_dir():
        rules_dir = _BUNDLED_SEMGREP_RULES_DIR
        _log(f"using bundled semgrep rules: {rules_dir}")
    else:
        rules_dir = Path(DEFAULT_SEMGREP_RULES_DIR)

    if not rules_dir.is_dir():
        _log(f"semgrep rules directory not found: {rules_dir}, custom semgrep rules will be skipped")

    # ── semgrep custom rules per category ───────────────────────────────
    if which("semgrep"):
        for a in activated:
            cat = a["category"]
            config_path = rules_dir / "solidity" / cat
            if config_path.is_dir():
                runs.append(
                    run_semgrep_category(repo, cat, rules_dir, output_dir=output_dir)
                )
            else:
                _log(f"semgrep rules dir not found: {config_path}, skipping {cat}")
    else:
        _log("semgrep not found, skipping custom semgrep rules")

    # ── custom slither detectors ────────────────────────────────────────
    detectors = list(custom_slither_detectors or [])

    # Auto-add plugin detectors for activated categories
    if _slither_plugin_installed():
        for a in activated:
            for det in CATEGORY_SLITHER_DETECTORS.get(a["category"], []):
                if det not in detectors:
                    detectors.append(det)
                    _log(f"auto-added slither plugin detector: {det} (via {a['category']})")
    else:
        needed = {d for a in activated for d in CATEGORY_SLITHER_DETECTORS.get(a["category"], [])}
        if needed:
            _log(f"slither-audit-core plugin not installed, skipping: {', '.join(needed)}")

    if detectors and which("slither"):
        for det in detectors:
            runs.append(
                run_slither_custom_detector(repo, det, output_dir=output_dir)
            )
    elif detectors:
        _log("slither not found, skipping custom detectors")

    # ── CodeQL SARIF analysis ───────────────────────────────────────────
    if which("codeql"):
        runs.append(run_codeql(repo, output_dir=output_dir))
        custom_rule_sets.append("codeql/solidity")
    else:
        _log("codeql not found, skipping")

    total = sum(len(r.findings) for r in runs)
    _log(f"total: {len(runs)} custom runs, {total} findings")

    result = StaticAnalysis(
        runs=runs,
        customRuleSets=custom_rule_sets,
        notes=notes,
        jev=jev_block,
    )

    # ── save summary ────────────────────────────────────────────────────
    summary_lines = [
        "=== Phase 3.1.2: Custom Pattern Matching ===",
        "",
        f"Activated categories: {len(activated)}",
    ]
    for a in activated:
        summary_lines.append(f"  {a['category']}: {a['reason']}")
    summary_lines.append(f"Custom runs: {len(runs)}")
    summary_lines.append(f"Total findings: {total}")
    for r in runs:
        summary_lines.append(f"  {r.tool}: {len(r.findings)} findings")
    summary_lines.append("")
    save_raw(output_dir, "phase-3.1.2-summary", "\n".join(summary_lines))

    return result
