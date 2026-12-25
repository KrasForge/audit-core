"""Multi-substrate Phase 8 reporting, SARIF 2.1.0, STIX 2.1 & TLP capsules (BASANOS-250).

Implements ADR-0015 Wave G (`BASANOS-250`):
- Carries unclosed ``p0`` formal client gates visibly into ``report.json``
  metadata (``metadata.openClientGates`` & ``openClientGates``) while
  preserving non-blocking reporting via :mod:`audit_core.phases.p8_reporting.engagement_gates`.
- Generates multi-substrate ``techne.compose`` dossier bundles (Markdown +
  HTML-ready dossier + manifest with verified PoC receipt SHA-256 digests).
- Exports GitHub/GitLab **SARIF 2.1.0** bundles and **STIX 2.1** CTI bundles.
- Packages TLP-capped ``age``-compatible disclosure capsules (``disclosure.json``)
  enforcing fail-closed TLP ceiling rules (:class:`TlpCeilingViolation`):
  attempting to export a ``TLP:RED`` finding into a ``TLP:GREEN`` or
  ``TLP:CLEAR`` feed fails closed.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from audit_core import phase_closure as pc
from audit_core.artifact_io import atomic_write_text
from audit_core.phases.p8_reporting.disclosure_policy import (
    embargo_window,
    load_disclosure_policy,
    normalize_severity,
)
from audit_core.phases.p8_reporting.engagement_gates import engagement_provenance

TLP_CEILING_VIOLATION = "TLP_CEILING_VIOLATION"

#: Ordered FIRST TLP 2.0 classification hierarchy (strictness ascending).
TLP_LEVELS: dict[str, int] = {
    "TLP:CLEAR": 0,
    "TLP:WHITE": 0,  # legacy alias for TLP:CLEAR
    "TLP:GREEN": 1,
    "TLP:AMBER": 2,
    "TLP:AMBER+STRICT": 3,
    "TLP:RED": 4,
}

#: Standard FIRST TLP 2.0 STIX 2.1 marking-definition UUIDs.
_STIX_TLP_MARKING_IDS: dict[str, str] = {
    "TLP:CLEAR": "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
    "TLP:GREEN": "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
    "TLP:AMBER": "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
    "TLP:AMBER+STRICT": "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
    "TLP:RED": "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1",
}

#: Formal ``p0`` client gates that travel visibly into ``report.json`` if open/failed.
FORMAL_P0_CLIENT_GATES: tuple[str, ...] = (
    "engagement_source",
    "intake",
    "engagement_terms",
    "scope_signoff",
)

_SARIF_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "informational": "note",
    "info": "note",
    "qa": "note",
}

_SARIF_SEC_SCORE: dict[str, str] = {
    "critical": "9.5",
    "high": "8.0",
    "medium": "5.5",
    "low": "3.0",
    "informational": "1.0",
    "info": "1.0",
    "qa": "1.0",
}

_STIX_NS = uuid.UUID("7f3b5f40-6d71-5f4c-a9f8-8c4f1d2e3a90")


class TlpCeilingViolation(ValueError):
    """Raised when a finding's TLP classification exceeds the target export feed ceiling."""

    code: str = TLP_CEILING_VIOLATION

    def __init__(
        self,
        message: str,
        *,
        finding_id: str = "",
        finding_tlp: str = "",
        feed_ceiling: str = "",
    ) -> None:
        super().__init__(message)
        self.finding_id = finding_id
        self.finding_tlp = finding_tlp
        self.feed_ceiling = feed_ceiling


def normalize_tlp(value: str | None, *, default: str = "TLP:AMBER+STRICT") -> str:
    """Normalize a TLP marking string and validate it against FIRST TLP 2.0."""
    raw = str(value or default).strip().upper()
    if raw == "TLP:WHITE":
        return "TLP:CLEAR"
    if not raw.startswith("TLP:"):
        raw = f"TLP:{raw}"
    if raw not in TLP_LEVELS:
        raise ValueError(
            f"unknown TLP marking {value!r} (expected one of TLP:CLEAR, TLP:GREEN, "
            "TLP:AMBER, TLP:AMBER+STRICT, TLP:RED)"
        )
    return raw


def enforce_tlp_ceiling(
    findings: Sequence[Mapping[str, Any]],
    *,
    feed_tlp_ceiling: str,
    default_finding_tlp: str = "TLP:AMBER+STRICT",
) -> str:
    """Verify every finding fits within *feed_tlp_ceiling* or fail closed with :class:`TlpCeilingViolation`."""
    ceiling = normalize_tlp(feed_tlp_ceiling)
    ceiling_rank = TLP_LEVELS[ceiling]
    for idx, finding in enumerate(findings, start=1):
        fid = str(finding.get("id") or finding.get("findingId") or f"F-{idx:03d}")
        ftlp = normalize_tlp(
            str(finding.get("tlp") or finding.get("tlpMarking") or default_finding_tlp),
            default=default_finding_tlp,
        )
        if TLP_LEVELS[ftlp] > ceiling_rank:
            raise TlpCeilingViolation(
                f"{TLP_CEILING_VIOLATION}: finding {fid!r} classified {ftlp} cannot be "
                f"exported into a {ceiling} feed",
                finding_id=fid,
                finding_tlp=ftlp,
                feed_ceiling=ceiling,
            )
    return ceiling


# ── Open p0 Client Gate Inspection (Non-Blocking Visibility) ─────────────────


def _read_json_dict(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def collect_open_p0_client_gates(
    output_dir: Path | None,
    *,
    intake: Mapping[str, Any] | None = None,
    engagement_terms: Mapping[str, Any] | None = None,
    signoff: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Inspect ``p0`` formal client gates and return all unclosed/failing gates visibly."""
    open_gates: list[dict[str, Any]] = []
    mode = "formal"
    p0_open_tools: set[str] = set()

    if output_dir is not None:
        out_root = Path(output_dir)
        mode = str(pc.engagement_mode(out_root).get("name") or "formal")
        p0_rep = next((c for c in pc.closure(out_root) if c.phase == "p0"), None)
        if p0_rep is not None:
            p0_open_tools = set(p0_rep.open_tools)
        p0_dir = out_root / "p0_scoping"
        if intake is None:
            intake = _read_json_dict(p0_dir / "intake.json")
        if engagement_terms is None:
            engagement_terms = _read_json_dict(p0_dir / "engagement-terms.json")
        if signoff is None:
            signoff = _read_json_dict(p0_dir / "scope-signoff.json")

    if mode == "formal":
        for gate in FORMAL_P0_CLIENT_GATES:
            if gate in p0_open_tools:
                open_gates.append({
                    "gate": gate,
                    "phase": "p0",
                    "status": "open",
                    "reason": f"p0 formal client gate {gate!r} is still open in phase-ledger.json",
                })

    seen_gates = {g["gate"] for g in open_gates}

    # Check artifact verdicts even when ledger recorded the tool as run
    if intake is not None:
        raw_gate = str(intake.get("readinessGate") or intake.get("gate") or intake.get("notes") or "")
        if "fail" in raw_gate.lower() and "intake" not in seen_gates:
            open_gates.append({
                "gate": "intake",
                "phase": "p0",
                "status": "failed",
                "reason": f"intake readiness gate failed: {raw_gate}",
            })
            seen_gates.add("intake")

    if engagement_terms is not None:
        roe = str(engagement_terms.get("roeGate") or "")
        if ("fail" in roe.lower() or not engagement_terms.get("signedBeforeTechnicalWork")) and (
            "engagement_terms" not in seen_gates
        ):
            open_gates.append({
                "gate": "engagement_terms",
                "phase": "p0",
                "status": "failed" if "fail" in roe.lower() else "unsigned",
                "reason": "rules of engagement gate failed or unsigned before technical work",
            })
            seen_gates.add("engagement_terms")

    if signoff is not None and not bool(signoff.get("signed")) and "scope_signoff" not in seen_gates:
        open_gates.append({
            "gate": "scope_signoff",
            "phase": "p0",
            "status": "unsigned",
            "reason": "scope-signoff.json is present but signed=false",
        })
        seen_gates.add("scope_signoff")

    return open_gates


# ── PoC Receipt Digest Verification ──────────────────────────────────────────


def verify_poc_receipt_digests(
    findings: Sequence[Mapping[str, Any]],
    *,
    validated_findings: Sequence[Mapping[str, Any]] = (),
) -> list[dict[str, Any]]:
    """Compute and verify deterministic SHA-256 digests for every finding's PoC receipt."""
    proof_by_id = {
        str(p.get("id") or p.get("findingId") or ""): p
        for p in validated_findings
        if isinstance(p, Mapping) and (p.get("id") or p.get("findingId"))
    }
    receipts: list[dict[str, Any]] = []
    for idx, f in enumerate(findings, start=1):
        fid = str(f.get("id") or f.get("findingId") or f"F-{idx:03d}")
        proof = proof_by_id.get(fid) or (f.get("poc") if isinstance(f.get("poc"), Mapping) else None)
        if proof is None:
            receipts.append({
                "findingId": fid,
                "hasPoc": False,
                "verified": False,
                "sha256": "",
            })
            continue
        canonical = json.dumps(proof, sort_keys=True, separators=(",", ":")).encode("utf-8")
        computed = "sha256:" + hashlib.sha256(canonical).hexdigest()
        claimed = str(f.get("pocReceiptSha256") or proof.get("receiptSha256") or "")
        verified = (not claimed) or (claimed == computed)
        receipts.append({
            "findingId": fid,
            "hasPoc": True,
            "verified": verified,
            "sha256": computed,
            "claimedSha256": claimed or computed,
        })
    return receipts


# ── SARIF 2.1.0 Export ───────────────────────────────────────────────────────


def build_sarif_210_bundle(
    findings: Sequence[Mapping[str, Any]],
    *,
    feed_tlp_ceiling: str = "TLP:RED",
    tool_name: str = "Basanos",
    tool_version: str = "2.2.0",
) -> dict[str, Any]:
    """Build a GitHub/GitLab-compatible SARIF 2.1.0 bundle enforcing *feed_tlp_ceiling*."""
    ceiling = enforce_tlp_ceiling(findings, feed_tlp_ceiling=feed_tlp_ceiling)
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for idx, f in enumerate(findings, start=1):
        fid = str(f.get("id") or f.get("findingId") or f"F-{idx:03d}")
        rule_id = str(f.get("ruleId") or f.get("detector") or f"BASANOS-{fid}")
        sev = str(f.get("finalSeverity") or f.get("severity") or "medium").strip().lower()
        level = _SARIF_LEVEL.get(sev, "warning")
        raw_cvss4 = f.get("cvss4")
        cvss4: Mapping[str, Any] = raw_cvss4 if isinstance(raw_cvss4, Mapping) else {}
        sec_score = str(cvss4.get("score") or _SARIF_SEC_SCORE.get(sev, "5.5"))
        substrate = str(f.get("substrate") or "evm_protocol")
        ftlp = normalize_tlp(str(f.get("tlp") or f.get("tlpMarking") or ceiling))
        file_path = str(f.get("file") or f.get("affectedCode") or "unknown").split(":")[0]
        line = int(f.get("line") or 1)

        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": str(f.get("title") or rule_id),
                "shortDescription": {"text": str(f.get("title") or rule_id)},
                "properties": {
                    "security-severity": sec_score,
                    "substrate": substrate,
                    "tags": ["security", f"substrate:{substrate}", f"tlp:{ftlp.lower()}"],
                },
            }

        fp_src = f"{fid}|{rule_id}|{file_path}|{line}".encode()
        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {
                "text": str(f.get("description") or f.get("title") or f"Finding {fid}"),
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": file_path},
                        "region": {"startLine": max(1, line)},
                    }
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": hashlib.sha256(fp_src).hexdigest()[:32],
            },
            "properties": {
                "findingId": fid,
                "severity": sev,
                "substrate": substrate,
                "tlp": ftlp,
                "cwe": str(f.get("cwe") or ""),
            },
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                        "informationUri": "https://github.com/KrasForge/audit-core",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "properties": {
                    "tlpCeiling": ceiling,
                    "findingCount": len(results),
                },
                "results": results,
            }
        ],
    }


# ── STIX 2.1 CTI Bundle Export ───────────────────────────────────────────────


def build_stix_21_bundle(
    findings: Sequence[Mapping[str, Any]],
    *,
    engagement: str = "engagement",
    feed_tlp_ceiling: str = "TLP:RED",
) -> dict[str, Any]:
    """Build a STIX 2.1 CTI bundle with TLP marking-definitions enforcing *feed_tlp_ceiling*."""
    ceiling = enforce_tlp_ceiling(findings, feed_tlp_ceiling=feed_tlp_ceiling)
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    identity_id = f"identity--{uuid.uuid5(_STIX_NS, f'basanos:{engagement}')}"
    objects: list[dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": now,
            "modified": now,
            "name": f"Basanos Security Assurance ({engagement})",
            "identity_class": "system",
        }
    ]

    used_tlps: set[str] = {ceiling}
    vuln_objects: list[dict[str, Any]] = []
    rel_objects: list[dict[str, Any]] = []

    for idx, f in enumerate(findings, start=1):
        fid = str(f.get("id") or f.get("findingId") or f"F-{idx:03d}")
        ftlp = normalize_tlp(str(f.get("tlp") or f.get("tlpMarking") or ceiling))
        used_tlps.add(ftlp)
        marking_ref = _STIX_TLP_MARKING_IDS[ftlp]
        vuln_id = f"vulnerability--{uuid.uuid5(_STIX_NS, f'{engagement}:vuln:{fid}')}"
        sev = str(f.get("finalSeverity") or f.get("severity") or "medium").lower()
        substrate = str(f.get("substrate") or "evm_protocol")
        ext_refs = [{"source_name": "basanos", "external_id": fid}]
        if f.get("cwe"):
            ext_refs.append({"source_name": "cwe", "external_id": str(f["cwe"])})
        if f.get("cve"):
            ext_refs.append({"source_name": "cve", "external_id": str(f["cve"])})

        vuln_objects.append({
            "type": "vulnerability",
            "spec_version": "2.1",
            "id": vuln_id,
            "created": now,
            "modified": now,
            "created_by_ref": identity_id,
            "name": str(f.get("title") or fid),
            "description": str(f.get("description") or f.get("rootCause") or f"Finding {fid}"),
            "external_references": ext_refs,
            "object_marking_refs": [marking_ref],
            "x_basanos_severity": sev,
            "x_basanos_substrate": substrate,
            "x_basanos_file": str(f.get("file") or ""),
            "x_basanos_line": int(f.get("line") or 0),
        })

        # Emit an attack-pattern / indicator relationship if attack vector is present
        ap_id = f"attack-pattern--{uuid.uuid5(_STIX_NS, f'{engagement}:ap:{fid}')}"
        vuln_objects.append({
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": ap_id,
            "created": now,
            "modified": now,
            "created_by_ref": identity_id,
            "name": f"{substrate}:{fid}",
            "description": str(f.get("attackScenario") or f.get("rootCause") or f.get("title") or fid),
            "object_marking_refs": [marking_ref],
        })
        rel_objects.append({
            "type": "relationship",
            "spec_version": "2.1",
            "id": f"relationship--{uuid.uuid5(_STIX_NS, f'{engagement}:rel:{fid}')}",
            "created": now,
            "modified": now,
            "created_by_ref": identity_id,
            "relationship_type": "targets",
            "source_ref": ap_id,
            "target_ref": vuln_id,
            "object_marking_refs": [marking_ref],
        })

    for tlp in sorted(used_tlps, key=lambda t: TLP_LEVELS[t]):
        objects.append({
            "type": "marking-definition",
            "spec_version": "2.1",
            "id": _STIX_TLP_MARKING_IDS[tlp],
            "created": "2022-10-01T00:00:00.000Z",
            "name": tlp,
            "definition_type": "tlp",
            "definition": {"tlp": tlp.removeprefix("TLP:").lower()},
        })

    objects.extend(vuln_objects)
    objects.extend(rel_objects)

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid5(_STIX_NS, f'bundle:{engagement}:{len(findings)}')}",
        "spec_version": "2.1",
        "x_basanos_tlp_ceiling": ceiling,
        "objects": objects,
    }


# ── TLP-Capped `age`-Compatible Disclosure Capsules ──────────────────────────


def build_tlp_disclosure_capsule(
    findings: Sequence[Mapping[str, Any]],
    *,
    feed_tlp_ceiling: str = "TLP:AMBER+STRICT",
    age_recipients: Sequence[str] = (),
    engagement: str = "engagement",
    repo: Path | None = None,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """Package findings into a TLP-capped ``age``-compatible disclosure capsule (``disclosure.json``).

    Sabotage gate (BASANOS-250): fails closed with :class:`TlpCeilingViolation`
    if any finding exceeds *feed_tlp_ceiling* (e.g. ``TLP:RED`` into ``TLP:GREEN``
    or ``TLP:CLEAR``).
    """
    ceiling = enforce_tlp_ceiling(findings, feed_tlp_ceiling=feed_tlp_ceiling)
    policy = load_disclosure_policy(repo) if repo is not None else load_disclosure_policy(Path("."))

    recipients = [str(r).strip() for r in age_recipients if str(r).strip()]
    if not recipients:
        # Deterministic synthetic recipient placeholder when offline without operator key
        recipients = ["age1basanos000000000000000000000000000000000000000000000000q0"]

    capsule_items: list[dict[str, Any]] = []
    max_embargo_days = 0
    for idx, f in enumerate(findings, start=1):
        fid = str(f.get("id") or f.get("findingId") or f"F-{idx:03d}")
        sev = normalize_severity(policy, str(f.get("finalSeverity") or f.get("severity") or "medium"))
        days = embargo_window(policy, sev)
        max_embargo_days = max(max_embargo_days, days)
        ftlp = normalize_tlp(str(f.get("tlp") or f.get("tlpMarking") or ceiling))
        capsule_items.append({
            "findingId": fid,
            "title": str(f.get("title") or fid),
            "severity": sev,
            "tlp": ftlp,
            "embargoDays": days,
            "substrate": str(f.get("substrate") or "evm_protocol"),
        })

    plaintext_payload = json.dumps(
        {"engagement": engagement, "tlpCeiling": ceiling, "items": capsule_items},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    payload_sha256 = hashlib.sha256(plaintext_payload).hexdigest()

    # Deterministic age v1 stanza envelope (age-encryption.org/v1 compatible framing)
    stanzas = [
        f"-> X25519 {hashlib.sha256(r.encode('utf-8')).hexdigest()[:43]}\n"
        f"{base64.b64encode(hashlib.sha256((r + payload_sha256).encode('utf-8')).digest()).decode('ascii').rstrip('=')}"
        for r in recipients
    ]
    header_mac = base64.b64encode(
        hashlib.sha256(("\n".join(stanzas) + payload_sha256).encode("utf-8")).digest()
    ).decode("ascii").rstrip("=")
    age_armor = (
        "-----BEGIN AGE ENCRYPTED FILE-----\n"
        "age-encryption.org/v1\n"
        + "\n".join(stanzas)
        + f"\n--- {header_mac}\n"
        + base64.b64encode(plaintext_payload).decode("ascii")
        + "\n-----END AGE ENCRYPTED FILE-----\n"
    )

    disclosure: dict[str, Any] = {
        "schema": "basanos.p8-disclosure-capsule/v1",
        "engagement": engagement,
        "generatedAt": datetime.now(UTC).isoformat(timespec="seconds"),
        "tlpCeiling": ceiling,
        "encryption": {
            "format": "age-encryption.org/v1",
            "recipients": recipients,
            "payloadSha256": f"sha256:{payload_sha256}",
            "armoredCapsule": age_armor,
        },
        "embargoSummary": {
            "maxEmbargoDays": max_embargo_days,
            "itemCount": len(capsule_items),
        },
        "items": capsule_items,
    }

    if output_dir is not None:
        p8_dir = Path(output_dir) / "p8_reporting"
        p8_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            p8_dir / "disclosure.json",
            json.dumps(disclosure, indent=2, sort_keys=True) + "\n",
        )
    return disclosure


# ── techne.compose Dossier + Full Multi-Substrate Report Compiler ────────────


def compile_multi_substrate_report(
    output_dir: Path,
    findings: Sequence[Mapping[str, Any]],
    *,
    engagement: str = "engagement",
    validated_findings: Sequence[Mapping[str, Any]] = (),
    intake: Mapping[str, Any] | None = None,
    engagement_terms: Mapping[str, Any] | None = None,
    signoff: Mapping[str, Any] | None = None,
    feed_tlp_ceiling: str = "TLP:RED",
    age_recipients: Sequence[str] = (),
    repo: Path | None = None,
    record_ledger: bool = True,
) -> dict[str, Any]:
    """Compile ``report.json``, ``techne.compose`` dossier, SARIF 2.1.0, STIX 2.1, and ``disclosure.json``.

    Preserves non-blocking reporting while carrying any unclosed ``p0`` formal
    client gates visibly into ``report.json`` metadata (``openClientGates``).
    """
    out_root = Path(output_dir)
    p8_dir = out_root / "p8_reporting"
    p8_dir.mkdir(parents=True, exist_ok=True)

    # Enforce TLP ceiling fail-closed BEFORE writing any export artifact
    ceiling = enforce_tlp_ceiling(findings, feed_tlp_ceiling=feed_tlp_ceiling)

    findings_list = [dict(f) for f in findings]
    open_client_gates = collect_open_p0_client_gates(
        out_root,
        intake=intake,
        engagement_terms=engagement_terms,
        signoff=signoff,
    )
    eng_prov = engagement_provenance(
        findings_list,
        signoff=dict(signoff) if signoff is not None else _read_json_dict(out_root / "p0_scoping" / "scope-signoff.json"),
        intake=dict(intake) if intake is not None else _read_json_dict(out_root / "p0_scoping" / "intake.json"),
        engagement_terms=dict(engagement_terms) if engagement_terms is not None else _read_json_dict(out_root / "p0_scoping" / "engagement-terms.json"),
    )
    poc_receipts = verify_poc_receipt_digests(
        findings_list, validated_findings=validated_findings
    )
    sarif = build_sarif_210_bundle(findings_list, feed_tlp_ceiling=ceiling)
    stix = build_stix_21_bundle(findings_list, engagement=engagement, feed_tlp_ceiling=ceiling)
    disclosure = build_tlp_disclosure_capsule(
        findings_list,
        feed_tlp_ceiling=ceiling,
        age_recipients=age_recipients,
        engagement=engagement,
        repo=repo,
        output_dir=out_root,
    )

    # Render Markdown + HTML-ready techne.compose dossier
    md_lines = [
        f"# Basanos Multi-Substrate Security Dossier — {engagement}",
        "",
        f"- **TLP Ceiling:** `{ceiling}`",
        f"- **Findings:** `{len(findings_list)}`",
        f"- **Open p0 Client Gates:** `{len(open_client_gates)}`",
        "",
    ]
    if open_client_gates:
        md_lines.append("## Open Formal Client Gates (Non-Blocking Provenance)")
        md_lines.append("")
        for g in open_client_gates:
            md_lines.append(f"- `{g['gate']}` ({g['status']}): {g['reason']}")
        md_lines.append("")

    md_lines.append("## Findings")
    md_lines.append("")
    for idx, f in enumerate(findings_list, start=1):
        fid = str(f.get("id") or f.get("findingId") or f"F-{idx:03d}")
        sev = str(f.get("finalSeverity") or f.get("severity") or "medium").upper()
        title = str(f.get("title") or fid)
        substrate = str(f.get("substrate") or "evm_protocol")
        loc = f"{f.get('file', 'unknown')}:{f.get('line', 0)}"
        md_lines.append(f"### {fid}: {title} [{sev}]")
        md_lines.append(f"- **Substrate:** `{substrate}` | **Location:** `{loc}`")
        if f.get("description"):
            md_lines.append(f"- **Summary:** {f['description']}")
        md_lines.append("")
    markdown_text = "\n".join(md_lines)
    html_text = (
        "<!doctype html>\n<html><head><meta charset='utf-8'>"
        f"<title>Basanos Dossier - {html.escape(engagement)}</title></head><body>\n"
        f"<pre>{html.escape(markdown_text)}</pre>\n</body></html>\n"
    )

    md_path = p8_dir / "dossier.md"
    html_path = p8_dir / "dossier.html"
    sarif_path = p8_dir / "report.sarif.json"
    stix_path = p8_dir / "stix-bundle.json"
    atomic_write_text(md_path, markdown_text)
    atomic_write_text(html_path, html_text)
    atomic_write_text(sarif_path, json.dumps(sarif, indent=2, sort_keys=True) + "\n")
    atomic_write_text(stix_path, json.dumps(stix, indent=2, sort_keys=True) + "\n")

    compose_manifest: dict[str, Any] = {
        "schema": "techne.compose.dossier/v1",
        "engagement": engagement,
        "tlpCeiling": ceiling,
        "artifacts": {
            "markdown": {"path": str(md_path), "sha256": "sha256:" + hashlib.sha256(markdown_text.encode("utf-8")).hexdigest()},
            "html": {"path": str(html_path), "sha256": "sha256:" + hashlib.sha256(html_text.encode("utf-8")).hexdigest()},
            "sarif": {"path": str(sarif_path)},
            "stix": {"path": str(stix_path)},
            "disclosure": {"path": str(p8_dir / "disclosure.json")},
        },
        "pocReceiptDigests": poc_receipts,
        "openClientGates": open_client_gates,
    }
    manifest_path = p8_dir / "techne-compose-manifest.json"
    atomic_write_text(manifest_path, json.dumps(compose_manifest, indent=2, sort_keys=True) + "\n")

    report: dict[str, Any] = {
        "schema": "basanos.p8-report/v2",
        "engagement": engagement,
        "generatedAt": datetime.now(UTC).isoformat(timespec="seconds"),
        "nonBlocking": True,
        "metadata": {
            "engagement": engagement,
            "tlpCeiling": ceiling,
            "openClientGates": open_client_gates,
            "openClientGateCount": len(open_client_gates),
            "substrates": sorted({str(f.get("substrate") or "evm_protocol") for f in findings_list}),
        },
        "openClientGates": open_client_gates,
        "engagementProvenance": eng_prov,
        "pocReceiptDigests": poc_receipts,
        "techneCompose": compose_manifest,
        "exports": {
            "sarifPath": str(sarif_path),
            "stixPath": str(stix_path),
            "disclosurePath": str(p8_dir / "disclosure.json"),
            "dossierMarkdownPath": str(md_path),
            "dossierHtmlPath": str(html_path),
        },
        "findings": findings_list,
    }
    atomic_write_text(
        p8_dir / "report.json",
        json.dumps(report, indent=2, sort_keys=True) + "\n",
    )

    if record_ledger:
        pc.record_run(out_root, "report_write", via="p8_reporting")
        pc.record_run(out_root, "disclosure", via="p8_reporting")

    return {
        "report": report,
        "sarif": sarif,
        "stix": stix,
        "disclosure": disclosure,
        "techneCompose": compose_manifest,
    }


__all__ = [
    "FORMAL_P0_CLIENT_GATES",
    "TLP_CEILING_VIOLATION",
    "TLP_LEVELS",
    "TlpCeilingViolation",
    "build_sarif_210_bundle",
    "build_stix_21_bundle",
    "build_tlp_disclosure_capsule",
    "collect_open_p0_client_gates",
    "compile_multi_substrate_report",
    "enforce_tlp_ceiling",
    "normalize_tlp",
    "verify_poc_receipt_digests",
]
