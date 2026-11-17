"""Findings bridge — normalise a pack's ``findings.json`` into the engine model.

The non-EVM packs (Solana, Soroban, ink!, …) each emit a ``<pack>/findings.json``
that is a list of flat :class:`~audit_core.solana.findings.Finding` records
(``detector``/``category``/``severity``/``confidence``/``message``/``file``/
``line``/``instruction``) and then stop. The engine's severity-triage phase (p7),
by contrast, ingests ``validated-findings.json`` — the shape produced by the EVM
p6 exploit-development phase (see :class:`audit_core.models.ValidatedFindings`).

:func:`bridge_findings` is a **pure** function that folds any pack's findings
payload into a ``validated-findings.json``-compatible dict so that pack findings
flow through the reused p7 → p10 (severity → report → remediation → monitoring)
pipeline unchanged. It is deliberately pack-agnostic: it only relies on the flat
Finding shape every pack shares, and best-effort-resolves the pack taxonomy for a
human title without a hard dependency on any pack module.

Design notes
------------
* **Severity fidelity.** p7's automated prep derives a *typical severity* from a
  finding's ``classification`` (see ``_CLASSIFICATION_TO_IMPACT`` in
  ``automated_severity_prep``). To keep the pack's severity flowing through the
  pipeline, the bridge picks a ``classification`` in the same severity tier as
  the pack finding, refined by category keywords for a better label. The
  original pack ``severity`` (normalised to the engine's Title-case form) and
  ``category`` are also preserved verbatim as provenance fields.
* **Confidence.** The pack's numeric ``confidence`` (0..1) is carried as
  provenance. p7 re-scores confidence from evidence signals (PoC / root-cause /
  quantified impact); bridged static-detector findings legitimately start with
  no PoC, so no PoC scaffold is fabricated here.
* **Provenance.** Every bridged finding keeps ``pack`` and ``detector`` so the
  origin survives all the way into the report.
"""

from __future__ import annotations

import importlib
from typing import Any

# ── severity normalisation ─────────────────────────────────────────────────

_SEVERITY_NORMAL: dict[str, str] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "med": "Medium",
    "low": "Low",
    "info": "Info",
    "informational": "Info",
}

# Pack severity string → engine severity tier used to pick a classification.
_TIER_BY_SEVERITY: dict[str, str] = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "med": "medium",
    "low": "low",
    "info": "low",
    "informational": "low",
}

# Neutral classification per tier when no category keyword matches. Each maps,
# via ``_CLASSIFICATION_TO_IMPACT``, to a typical severity equal to the tier.
_TIER_DEFAULT_CLASSIFICATION: dict[str, str] = {
    "critical": "theft",          # Critical
    "high": "insolvency",         # High
    "medium": "trust-violation",  # Medium
    "low": "misconfiguration",    # Low
}

# Category-id substring → classification, applied only within the matching tier
# so the chosen classification never changes the finding's severity tier.
_TIER_RULES: dict[str, tuple[tuple[str, str], ...]] = {
    "critical": (),
    "high": (
        ("governance", "governance-capture"),
        ("voting", "governance-capture"),
        ("flash", "governance-capture"),
        ("upgrade", "governance-capture"),
        ("authority", "governance-capture"),
        ("replay", "replay"),
        ("signature", "replay"),
        ("permanent", "permanent-freeze"),
    ),
    "medium": (
        ("oracle", "oracle-abuse"),
        ("price", "oracle-abuse"),
        ("feed", "oracle-abuse"),
        ("dos", "dos"),
        ("grief", "dos"),
        ("liveness", "dos"),
        ("round", "dilution"),
        ("dilut", "dilution"),
        ("redempt", "unfair-redemption"),
        ("freeze", "temporary-freeze"),
        ("pause", "temporary-freeze"),
    ),
    "low": (
        ("leak", "information-leak"),
        ("disclos", "information-leak"),
        ("info", "information-leak"),
    ),
}


def normalize_severity(severity: str) -> str:
    """Map a pack severity (``high``/``medium``/``low``/``info``) to engine form.

    Returns the Title-case engine severity (``High``/``Medium``/``Low``/``Info``/
    ``Critical``) or ``""`` for an unrecognised value.
    """
    return _SEVERITY_NORMAL.get(severity.strip().lower(), "")


def classify(category: str, severity: str) -> str:
    """Pick an engine ``classification`` for a pack finding.

    The classification is chosen within the pack severity's tier so the p7
    automated prep derives a *typical severity* equal to the pack severity;
    category keywords refine the label within that tier.
    """
    tier = _TIER_BY_SEVERITY.get(severity.strip().lower(), "")
    if not tier:
        return ""
    cat = category.strip().lower()
    for keyword, classification in _TIER_RULES.get(tier, ()):
        if keyword in cat:
            return classification
    return _TIER_DEFAULT_CLASSIFICATION[tier]


# ── taxonomy title resolution ──────────────────────────────────────────────


def _humanize(category: str) -> str:
    """Fallback title: ``missing-signer-check`` → ``Missing signer check``."""
    words = category.replace("_", " ").replace("-", " ").split()
    if not words:
        return category
    return " ".join(words).capitalize()


# Pack name (the ``<out>/<pack>/`` directory and the ``pack`` argument) → the
# ``audit_core.<module>`` package, where the two differ. The Move pack writes
# ``move/`` but lives in ``audit_core.move_lang``, so ``audit_core.move.taxonomy``
# failed to import and every Move finding silently got a humanised id instead of
# its taxonomy title.
_PACK_MODULE: dict[str, str] = {"move": "move_lang", "rust-wasm": "rust_wasm"}


def _taxonomy_title(pack: str, category: str) -> str:
    """Resolve a human title for *category* from ``audit_core.<pack>.taxonomy``.

    Best-effort: any import/lookup failure falls back to a humanised id, so the
    bridge stays pack-agnostic and never hard-depends on a pack module.
    """
    if not category:
        return ""
    if not pack:
        return _humanize(category)
    try:
        module: Any = importlib.import_module(
            f"audit_core.{_PACK_MODULE.get(pack, pack)}.taxonomy"
        )
    except Exception:
        return _humanize(category)

    getter = getattr(module, "get", None)
    if callable(getter):
        try:
            title = getattr(getter(category), "title", "")
            if title:
                return str(title)
        except Exception:
            pass

    categories = getattr(module, "CATEGORIES", None)
    if isinstance(categories, dict) and category in categories:
        title = getattr(categories[category], "title", "")
        if title:
            return str(title)

    return _humanize(category)


# ── the bridge ──────────────────────────────────────────────────────────────


def bridge_finding(raw: dict, *, pack: str, index: int) -> dict:
    """Normalise one pack Finding dict into an engine validated-finding dict."""
    detector = str(raw.get("detector") or "")
    category = str(raw.get("category") or "")
    pack_severity = str(raw.get("severity") or "")
    message = str(raw.get("message") or "")
    instruction = str(raw.get("instruction") or "")
    file = str(raw.get("file") or "")
    line = raw.get("line") or 0
    try:
        confidence = float(raw.get("confidence") or 0.0)
    except (TypeError, ValueError):
        confidence = 0.0

    id_parts = [pack or "pack", f"{index + 1:03d}"]
    if detector:
        id_parts.append(detector)
    finding_id = "-".join(id_parts)

    title = _taxonomy_title(pack, category) or message or category
    source = f"{pack}:{detector}" if detector else pack

    # NOTE: no ``poc`` key is emitted — a truthy empty dict would make p7's
    # ``has_poc``/``realistic`` heuristics fire. Static-detector findings have
    # no proof-of-concept until an auditor validates them.
    return {
        "id": finding_id,
        "title": title,
        "status": "reported",
        "classification": classify(category, pack_severity),
        "rootCause": "",
        "impact": message,
        "preconditions": [],
        "callSequence": [],
        # provenance preserved verbatim
        "pack": pack,
        "detector": detector,
        "category": category,
        "severity": normalize_severity(pack_severity),
        "confidence": confidence,
        "message": message,
        "instruction": instruction,
        "file": file,
        "line": line,
        "source": source,
        "sourcePhase": "pack-bridge",
        "sourceId": source,
    }


def bridge_findings(findings_json: dict, *, pack: str) -> dict:
    """Fold a pack ``findings.json`` payload into a ``validated-findings.json`` dict.

    *findings_json* is the parsed pack artefact (``{"findings": [...], ...}``); a
    bare list of findings is also accepted defensively. The returned dict is
    directly consumable by the p7 automated severity prep: it carries a
    ``findings`` list of normalised engine findings plus ``discarded`` (empty),
    with ``pack``/``source``/``counts`` metadata for provenance and summaries.
    """
    if isinstance(findings_json, list):
        raw_findings: list[Any] = findings_json
    elif isinstance(findings_json, dict):
        raw_findings = findings_json.get("findings") or []
    else:
        raw_findings = []

    findings: list[dict] = []
    counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for i, raw in enumerate(raw_findings):
        if not isinstance(raw, dict):
            continue
        bridged = bridge_finding(raw, pack=pack, index=i)
        findings.append(bridged)
        key = normalize_severity(str(raw.get("severity") or "")).lower()
        if key in counts:
            counts[key] += 1

    return {
        "findings": findings,
        "discarded": [],
        "pack": pack,
        "source": "pack-bridge",
        "findingCount": len(findings),
        "counts": counts,
    }
