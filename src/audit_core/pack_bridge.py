"""Findings bridge: route a pack's ``findings.json`` into the engine as *candidates*.

The non-EVM packs each emit a ``<pack>/findings.json`` of flat records
(``detector``/``category``/``severity``/``confidence``/``message``/``file``/
``line``/``instruction``). Those are static-detector hits. This bridge used to
write them straight into ``p6/validated-findings.json``, which let an unproven
regex match skip the PoC gate every EVM finding has to pass (AUDIT-201).

Under ``pack_bridge_api = "v1"`` a hit goes to exactly two places:

* ``p4_manual_review/findings.json``, as an open finding to review;
* ``p6_exploit_development/exploit-candidates.json``, as something to prove.

It reaches ``validated-findings.json`` only with a verified execution receipt
(:mod:`audit_core.pack_receipt`) or a schema-checked non-exploit carve-out
(:mod:`audit_core.validation_gate`). A receipt that fails verification is
reported on the candidate rather than dropped, so "we tried and it does not
hold" stays distinguishable from "nobody tried".

:func:`bridge_findings` is the pure core and :func:`route_findings` the shell
that writes. Severity fidelity: the bridge picks a ``classification`` in the same
tier as the pack finding, so p7 derives the pack's own severity; the original
``severity``, ``category``, ``confidence``, ``pack`` and ``detector`` are kept
verbatim as provenance.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from audit_core.pack_api import PACK_BRIDGE_API, pack_module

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


def _taxonomy_title(pack: str, category: str) -> str:
    """Resolve a human title for *category* from the pack's taxonomy.

    Best-effort: any import/lookup failure falls back to a humanised id, so the
    bridge stays pack-agnostic and never hard-depends on a pack module.
    """
    if not category:
        return ""
    if not pack:
        return _humanize(category)
    try:
        module: Any = pack_module(pack, "taxonomy")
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
    """Normalise one pack Finding dict into an engine *candidate* dict."""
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
        "status": "candidate",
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
        "readyForPoc": True,
    }


def _rows(findings_json: object) -> list[dict]:
    raw = findings_json if isinstance(findings_json, list) else (
        findings_json.get("findings") if isinstance(findings_json, dict) else None)
    return [r for r in raw if isinstance(r, dict)] if isinstance(raw, list) else []


def bridge_findings(
    findings_json: object, *, pack: str,
    proofs: Mapping[str, dict] | None = None,
) -> dict:
    """Split a pack payload into proven ``findings`` and unproven ``candidates``.

    *proofs* maps a finding id to what :func:`route_findings` established about
    its receipt: ``{"ok": bool, "reason": str, "receipt": dict}``. Without it
    nothing but a valid carve-out is a finding. Pure: no file is read here.
    """
    from audit_core.validation_gate import carve_out_error, with_carve_out

    proofs = proofs or {}
    findings: list[dict] = []
    candidates: list[dict] = []
    counts = dict.fromkeys(("critical", "high", "medium", "low", "info"), 0)
    for i, raw in enumerate(_rows(findings_json)):
        row = bridge_finding(raw, pack=pack, index=i)
        key = row["severity"].lower()
        if key in counts:
            counts[key] += 1
        proof = proofs.get(row["id"]) or {}
        if proof.get("ok"):
            receipt = proof["receipt"]
            row.update(status="proven", receipt=receipt, poc={
                "file": receipt["pocFile"], "command": " ".join(receipt["argv"]),
                "verified": True, "scaffold": False,
            })
            findings.append(row)
            continue
        carve_out = raw.get("nonExploit")
        if carve_out is not None:
            error = carve_out_error(carve_out, severity=row["severity"])
            if not error:
                findings.append(with_carve_out(row, carve_out))
                continue
            row["notValidatedReason"] = f"non-exploit carve-out rejected: {error}"
        else:
            row["notValidatedReason"] = proof.get("reason") or (
                f"static detector hit with no {pack}-dynamic or {pack}-prove "
                f"execution receipt")
        candidates.append(row)

    return {
        "findings": findings,
        "candidates": candidates,
        "discarded": [],
        "pack": pack,
        "source": "pack-bridge",
        "bridgeApi": PACK_BRIDGE_API,
        "findingCount": len(findings),
        "candidateCount": len(candidates),
        "counts": counts,
    }


def finding_by_id(findings_json: object, pack: str, finding_id: str) -> dict | None:
    """The raw pack record that bridges to *finding_id*."""
    for i, raw in enumerate(_rows(findings_json)):
        if bridge_finding(raw, pack=pack, index=i)["id"] == finding_id:
            return raw
    return None


def _read(path: Path) -> dict:
    """An existing artefact, refusing to treat a corrupt one as empty."""
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} is not a JSON object; refusing to overwrite it")
    return data


def _replace_pack_rows(path: Path, key: str, pack: str, rows: list[dict]) -> None:
    """Swap in this pack's rows, leaving every other producer's untouched."""
    from audit_core.artifact_io import atomic_write_text
    from audit_core.filelock import artifact_lock

    with artifact_lock(path):
        data = _read(path)
        kept = [r for r in data.get(key) or []
                if not (isinstance(r, dict) and r.get("pack") == pack)]
        atomic_write_text(
            path, json.dumps({**data, key: kept + rows}, indent=2) + "\n")


def route_findings(
    findings_json: object, *, pack: str, output_dir: Path, program: Path,
) -> dict:
    """Bridge *findings_json* and write every artefact it belongs in.

    The one writer for both ``pack-bridge`` and each ``<pack>-run``. Those used
    to serialise the payload themselves, as ``validated-findings.json``, which
    was twelve more routes around the gate.
    """
    from audit_core.pack_receipt import load_receipts, verify_receipt
    from audit_core.phases.p4_manual_review.manual_findings import record_pack_findings

    receipts = load_receipts(output_dir, pack)
    proofs: dict[str, dict] = {}
    for i, raw in enumerate(_rows(findings_json)):
        fid = bridge_finding(raw, pack=pack, index=i)["id"]
        if fid in receipts:
            receipt, path = receipts[fid]
            reason = verify_receipt(
                receipt, path, raw, pack=pack, finding_id=fid, program=program)
            proofs[fid] = {"ok": not reason, "receipt": receipt,
                           "reason": f"receipt rejected: {reason}" if reason else ""}

    payload = bridge_findings(findings_json, pack=pack, proofs=proofs)
    p6 = output_dir / "p6_exploit_development"
    record_pack_findings(
        output_dir / "p4_manual_review", pack,
        payload["findings"] + payload["candidates"])
    _replace_pack_rows(
        p6 / "exploit-candidates.json", "candidates", pack, payload["candidates"])
    _replace_pack_rows(
        p6 / "validated-findings.json", "findings", pack, payload["findings"])
    return payload
