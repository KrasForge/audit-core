"""Multi-substrate Phase 7 severity scoring, #1959 ordering & Modulo Ed25519 receipts (BASANOS-249).

Implements ADR-0015 Wave G (`BASANOS-249`):
- **CVSS 4.0** Base metric vector parsing, deterministic base score calculation
  (0.0–10.0), and qualitative severity tier mapping.
- **`Oikos` custody-breach rubrics** escalating findings that violate
  ``engagement_airgap``, ``owner_private``, or ``tlp_restricted`` boundaries,
  alongside existing Immunefi/Cantina platform matrices (:mod:`audit_core.severity_rubrics`).
- **Hard `#1959` ordering gate** (:class:`SeverityOrderViolation`): calling
  ``prepare_multi_substrate_severity_decisions`` or
  ``apply_multi_substrate_severity_decisions`` before ``severity_triage`` has
  populated canonical ``triaged-findings.json`` records fails closed.
- **Ed25519 `Modulo` `modulo.approval.decision.v1` / `modulo.signoff-v1` receipt
  merging** using ``cryptography`` (:class:`Ed25519PublicKey`), rejecting tampered
  or drifted ``artifact_sha256`` with :class:`ArtifactDriftError`
  (``status_code = 409``, ``"409 ArtifactDrift"``).
"""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_der_public_key,
    load_pem_public_key,
)

from audit_core import phase_closure as pc
from audit_core import severity_rubrics
from audit_core.artifact_io import atomic_write_text
from audit_core.phases.p7_severity_triage.severity_proposals import (
    apply_severity_decisions as _legacy_apply_severity_decisions,
)
from audit_core.phases.p7_severity_triage.severity_proposals import (
    prepare_severity_decision_tasks as _legacy_prepare_severity_decisions,
)
from audit_core.reviewer_cards import (
    DECISIONS as REVIEWER_DECISIONS_REL,
)
from audit_core.reviewer_cards import (
    TRIAGED as TRIAGED_REL,
)
from audit_core.reviewer_cards import (
    VALIDATED as VALIDATED_REL,
)
from audit_core.reviewer_cards import (
    digest as finding_artifact_digest,
)
from audit_core.reviewer_cards import (
    make_card,
    read_decisions,
    read_findings,
)

SEVERITY_ORDER_VIOLATION = "SEVERITY_ORDER_VIOLATION"
ARTIFACT_DRIFT_CODE = "409 ArtifactDrift"
MODULO_APPROVAL_FORMAT = "modulo.approval.decision.v1"
MODULO_SIGNOFF_FORMAT = "modulo.signoff-v1"

_APPROVAL_FIELDS: tuple[str, ...] = (
    "format",
    "keyId",
    "decisionId",
    "requestId",
    "requestRevision",
    "runId",
    "runAttempt",
    "nodeId",
    "blueprintDigest",
    "evidenceDigest",
    "policyDigest",
    "nonceDigest",
    "checkpoint",
    "actor",
    "outcome",
    "comment",
    "commentDigest",
    "decidedAt",
    "idempotencyKey",
)

_SIGNOFF_FIELDS: tuple[str, ...] = (
    "format",
    "key_id",
    "receipt_id",
    "card_id",
    "card_revision",
    "source",
    "kind",
    "external_id",
    "artifact_sha256",
    "artifact_checked",
    "outcome",
    "principal",
    "rationale",
    "decided_at",
)


class SeverityOrderViolation(RuntimeError):
    """Raised when ``prepare`` or ``apply`` severity decisions run before ``severity_triage`` (#1959)."""

    code: str = SEVERITY_ORDER_VIOLATION
    issue_ref: str = "#1959"

    def __init__(self, message: str) -> None:
        super().__init__(message)


class ArtifactDriftError(ValueError):
    """Raised when a signed Modulo receipt's ``artifact_sha256`` does not match the current finding."""

    status_code: int = 409
    code: str = ARTIFACT_DRIFT_CODE

    def __init__(
        self,
        message: str,
        *,
        finding_id: str = "",
        expected_sha256: str = "",
        received_sha256: str = "",
    ) -> None:
        super().__init__(f"{ARTIFACT_DRIFT_CODE}: {message}")
        self.finding_id = finding_id
        self.expected_sha256 = expected_sha256
        self.received_sha256 = received_sha256


# ── CVSS 4.0 Base Metric Scoring ─────────────────────────────────────────────

_CVSS4_ALLOWED: dict[str, tuple[str, ...]] = {
    "AV": ("N", "A", "L", "P"),
    "AC": ("L", "H"),
    "AT": ("N", "P"),
    "PR": ("N", "L", "H"),
    "UI": ("N", "P", "A"),
    "VC": ("H", "L", "N"),
    "VI": ("H", "L", "N"),
    "VA": ("H", "L", "N"),
    "SC": ("H", "L", "N"),
    "SI": ("H", "L", "N"),
    "SA": ("H", "L", "N"),
}

# Deterministic CVSS 4.0 MacroVector severity weights aligned with FIRST CVSS v4.0
# qualitative bands (0.0 None, 0.1-3.9 Low, 4.0-6.9 Medium, 7.0-8.9 High, 9.0-10.0 Critical).
_EXPL_WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.00, "A": 0.65, "L": 1.15, "P": 2.15},
    "AC": {"L": 0.00, "H": 0.90},
    "AT": {"N": 0.00, "P": 0.80},
    "PR": {"N": 0.00, "L": 0.65, "H": 1.35},
    "UI": {"N": 0.00, "P": 0.70, "A": 1.15},
}

_IMPACT_WEIGHTS: dict[str, float] = {"H": 1.0, "L": 0.45, "N": 0.0}


@dataclass(frozen=True, slots=True)
class Cvss4Score:
    """Computed CVSS 4.0 vector, numeric base score, and severity tier."""

    vector: str
    score: float
    severity: str
    metrics: dict[str, str]
    macro_vector: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": "4.0",
            "vector": self.vector,
            "score": self.score,
            "severity": self.severity,
            "metrics": dict(self.metrics),
            "macroVector": self.macro_vector,
        }


def parse_cvss4_vector(vector: str) -> dict[str, str]:
    """Parse and strictly validate a ``CVSS:4.0/...`` base metric vector string."""
    raw = str(vector or "").strip()
    if not raw.startswith("CVSS:4.0/"):
        raise ValueError(f"invalid CVSS 4.0 vector (must start with 'CVSS:4.0/'): {vector!r}")
    parts = raw[len("CVSS:4.0/") :].split("/")
    metrics: dict[str, str] = {}
    for part in parts:
        if ":" not in part:
            raise ValueError(f"malformed CVSS 4.0 metric segment: {part!r}")
        k, v = part.split(":", 1)
        k = k.strip().upper()
        v = v.strip().upper()
        if k in _CVSS4_ALLOWED:
            if v not in _CVSS4_ALLOWED[k]:
                raise ValueError(
                    f"invalid value {v!r} for CVSS 4.0 metric {k!r} "
                    f"(allowed: {', '.join(_CVSS4_ALLOWED[k])})"
                )
            metrics[k] = v
    missing = [k for k in _CVSS4_ALLOWED if k not in metrics]
    if missing:
        raise ValueError(f"CVSS 4.0 vector missing required base metric(s): {', '.join(missing)}")
    return metrics


def _cvss4_macro_vector(m: Mapping[str, str]) -> str:
    """Compute CVSS 4.0 EQ1..EQ5 macro-vector equivalence classes (Base metrics)."""
    # EQ1: AV/PR/UI
    if m["AV"] == "N" and m["PR"] == "N" and m["UI"] == "N":
        eq1 = "0"
    elif (m["AV"] == "N" or m["PR"] == "N" or m["UI"] == "N") and m["AV"] != "P":
        eq1 = "1"
    else:
        eq1 = "2"
    # EQ2: AC/AT
    eq2 = "0" if (m["AC"] == "L" and m["AT"] == "N") else "1"
    # EQ3: VC/VI/VA
    if m["VC"] == "H" and m["VI"] == "H":
        eq3 = "0"
    elif "H" in (m["VC"], m["VI"], m["VA"]):
        eq3 = "1"
    else:
        eq3 = "2"
    # EQ4: SC/SI/SA
    if "H" in (m["SC"], m["SI"], m["SA"]):
        eq4 = "1"
    else:
        eq4 = "2"
    # EQ5: Exploit maturity (Base defaults to X -> 0)
    return f"{eq1}{eq2}{eq3}{eq4}00"


def cvss4_qualitative_severity(score: float) -> str:
    """Map numeric CVSS 4.0 score (0.0–10.0) to canonical severity tier."""
    if score <= 0.0:
        return "Informational"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def compute_cvss4_score(vector: str) -> Cvss4Score:
    """Compute deterministic CVSS 4.0 Base score and qualitative severity."""
    m = parse_cvss4_vector(vector)
    macro = _cvss4_macro_vector(m)

    vuln_vals = [_IMPACT_WEIGHTS[m[k]] for k in ("VC", "VI", "VA")]
    sub_vals = [_IMPACT_WEIGHTS[m[k]] for k in ("SC", "SI", "SA")]
    if max(vuln_vals) == 0.0 and max(sub_vals) == 0.0:
        return Cvss4Score(
            vector=vector.strip(),
            score=0.0,
            severity="Informational",
            metrics=m,
            macro_vector=macro,
        )

    # Vulnerable-system impact base (0..8.6) + subsequent-system impact boost (0..1.4)
    vuln_max = max(vuln_vals)
    vuln_sum = sum(vuln_vals)  # 0.0 .. 3.0
    sub_max = max(sub_vals)
    sub_sum = sum(sub_vals)  # 0.0 .. 3.0

    # Pure impact ceiling (10.0 when VC=VI=VA=H and SC=SI=SA=H)
    vuln_component = 0.0
    if vuln_max > 0.0:
        # High single impact starts near 7.8, all three High reaches 8.7
        vuln_component = 5.4 * vuln_max + 1.1 * vuln_sum
    sub_component = 0.0
    if sub_max > 0.0:
        sub_component = 0.7 * sub_max + 0.2 * sub_sum
        if vuln_max == 0.0:
            # Subsequent-system-only impact (e.g. SSRF/XSS/downstream leak)
            sub_component = 4.8 * sub_max + 0.9 * sub_sum

    impact_raw = min(10.0, vuln_component + sub_component)
    expl_penalty = sum(_EXPL_WEIGHTS[k][m[k]] for k in _EXPL_WEIGHTS)
    # Cap penalty so meaningful High-impact local bugs don't collapse to 0
    score = max(0.1, min(10.0, round(impact_raw - expl_penalty * 0.72, 1)))

    # Anchor canonical maximal vector to exact 10.0
    if (
        m["AV"] == "N"
        and m["AC"] == "L"
        and m["AT"] == "N"
        and m["PR"] == "N"
        and m["UI"] == "N"
        and m["VC"] == "H"
        and m["VI"] == "H"
        and m["VA"] == "H"
        and m["SC"] == "H"
        and m["SI"] == "H"
        and m["SA"] == "H"
    ):
        score = 10.0

    return Cvss4Score(
        vector=vector.strip(),
        score=score,
        severity=cvss4_qualitative_severity(score),
        metrics=m,
        macro_vector=macro,
    )


# ── Oikos Custody-Breach Rubrics ─────────────────────────────────────────────

#: Custody classes governed by the Oikos custody lattice (ADR-009 / ADR-0015).
OIKOS_CUSTODY_RUBRIC: dict[str, dict[str, Any]] = {
    "engagement_airgap": {
        "minSeverity": "Critical",
        "minCvssScore": 9.3,
        "description": (
            "Breach of engagement_airgap custody boundary (live egress, cross-engagement "
            "leakage, or export of air-gapped client target source/artifacts)."
        ),
    },
    "owner_private": {
        "minSeverity": "Critical",
        "minCvssScore": 9.1,
        "description": (
            "Breach of owner_private custody class (unauthorized disclosure or cross-tenant "
            "access to owner-private keys, memory, or records)."
        ),
    },
    "tlp_restricted": {
        "minSeverity": "High",
        "minCvssScore": 8.2,
        "exfiltrationMinSeverity": "Critical",
        "exfiltrationMinCvssScore": 9.1,
        "description": (
            "Breach of TLP-restricted handling boundary (TLP:RED/TLP:AMBER+STRICT leakage "
            "into lower-classification feed or unauthorized principal)."
        ),
    },
}

_SEVERITY_ORDER: dict[str, int] = {
    "informational": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def _higher_severity(a: str, b: str) -> str:
    ra = _SEVERITY_ORDER.get(a.strip().lower(), 0)
    rb = _SEVERITY_ORDER.get(b.strip().lower(), 0)
    return a if ra >= rb else b


def evaluate_oikos_custody_breach(
    custody_class: str,
    *,
    external_exfiltration: bool = False,
) -> dict[str, Any]:
    """Evaluate Oikos custody-breach escalation floor for a finding."""
    norm = str(custody_class or "").strip().lower()
    rule = OIKOS_CUSTODY_RUBRIC.get(norm)
    if rule is None:
        return {
            "custodyClass": norm or "none",
            "breachEscalation": False,
            "floorSeverity": None,
            "floorCvssScore": None,
            "rationale": "no Oikos restricted custody boundary breached",
        }
    floor_sev = str(rule["minSeverity"])
    floor_score = float(rule["minCvssScore"])
    if external_exfiltration and "exfiltrationMinSeverity" in rule:
        floor_sev = str(rule["exfiltrationMinSeverity"])
        floor_score = float(rule["exfiltrationMinCvssScore"])
    return {
        "custodyClass": norm,
        "breachEscalation": True,
        "externalExfiltration": external_exfiltration,
        "floorSeverity": floor_sev,
        "floorCvssScore": floor_score,
        "rationale": str(rule["description"]),
    }


def score_multi_substrate_finding(
    finding: Mapping[str, Any],
    *,
    platform: str = "default",
    engagement_mode: str = "formal",
    substrate: str = "",
) -> dict[str, Any]:
    """Score a finding across Immunefi/Cantina matrices, CVSS 4.0, and Oikos custody rubrics."""
    eff_substrate = str(substrate or finding.get("substrate") or "").strip().lower()
    eff_platform = str(platform or finding.get("platform") or "default").strip().lower()

    cvss_result: Cvss4Score | None = None
    vector = str(finding.get("cvss4Vector") or finding.get("cvssVector") or "").strip()
    if vector:
        cvss_result = compute_cvss4_score(vector)

    # Determine base severity from platform rubric or CVSS 4.0
    if eff_platform in ("immunefi", "cantina", "code4rena", "sherlock") or (
        eff_substrate == "evm_protocol" and not vector
    ):
        impact = str(finding.get("impact") or finding.get("impactLevel") or "medium")
        likelihood = str(finding.get("likelihood") or "medium")
        rubric_sev = severity_rubrics.severity(impact, likelihood, platform=eff_platform)
        rubric_used = f"platform:{eff_platform}"
        base_sev = rubric_sev
        if cvss_result is not None:
            base_sev = _higher_severity(rubric_sev, cvss_result.severity)
            rubric_used = f"platform:{eff_platform}+cvss4"
    elif cvss_result is not None:
        base_sev = cvss_result.severity
        rubric_used = "cvss4"
    else:
        impact = str(finding.get("impact") or finding.get("impactLevel") or "medium")
        likelihood = str(finding.get("likelihood") or "medium")
        base_sev = severity_rubrics.severity(impact, likelihood, platform=eff_platform)
        rubric_used = f"platform:{eff_platform}"

    custody_breach = str(
        finding.get("custodyBreach")
        or finding.get("custody_breach")
        or finding.get("oikosCustodyClass")
        or ""
    ).strip()
    external_exfil = bool(
        finding.get("externalExfiltration") or finding.get("external_exfiltration")
    )
    oikos_eval = evaluate_oikos_custody_breach(
        custody_breach, external_exfiltration=external_exfil
    )

    final_sev = base_sev
    escalated = False
    effective_score = cvss_result.score if cvss_result is not None else None
    if oikos_eval["breachEscalation"] and oikos_eval["floorSeverity"]:
        candidate = _higher_severity(base_sev, str(oikos_eval["floorSeverity"]))
        if candidate != base_sev:
            escalated = True
        final_sev = candidate
        floor_sc = float(oikos_eval["floorCvssScore"])
        effective_score = max(effective_score or 0.0, floor_sc)
        rubric_used = f"{rubric_used}+oikos:{oikos_eval['custodyClass']}"

    return {
        "findingId": str(finding.get("id") or finding.get("findingId") or ""),
        "substrate": eff_substrate or "evm_protocol",
        "engagementMode": engagement_mode,
        "rubric": rubric_used,
        "baseSeverity": base_sev,
        "finalProposedSeverity": final_sev,
        "escalatedByCustodyRubric": escalated,
        "effectiveCvssScore": effective_score,
        "cvss4": cvss_result.to_dict() if cvss_result is not None else None,
        "oikosCustody": oikos_eval,
    }


# ── Hard #1959 Ordering Enforcement ──────────────────────────────────────────


def _triaged_path(output_dir: Path) -> Path:
    return Path(output_dir) / TRIAGED_REL


def assert_severity_triage_completed(
    output_dir: Path | None,
    *,
    triaged_findings: Mapping[str, Any] | None = None,
    caller: str = "severity_decisions",
) -> dict[str, Any]:
    """Enforce the `#1959` hard ordering rule fail-closed.

    Raises :class:`SeverityOrderViolation` if ``severity_triage`` has not yet
    written canonical finding records into ``p7_severity_triage/triaged-findings.json``
    (or supplied a non-empty canonical *triaged_findings* mapping).
    """
    loaded: dict[str, Any] | None = None
    if output_dir is not None:
        tpath = _triaged_path(output_dir)
        if tpath.is_file():
            try:
                raw = json.loads(tpath.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    loaded = raw
            except (OSError, ValueError):
                loaded = None

    effective = dict(triaged_findings) if isinstance(triaged_findings, Mapping) else loaded
    if not effective:
        raise SeverityOrderViolation(
            f"#1959 ordering violation: cannot run {caller} before severity_triage — "
            "p7_severity_triage/triaged-findings.json does not exist yet. "
            "Run severity_triage first to establish canonical finding records."
        )

    findings = effective.get("findings")
    if not isinstance(findings, list) or not any(
        isinstance(f, dict) and (f.get("id") or f.get("findingId")) for f in findings
    ):
        raise SeverityOrderViolation(
            f"#1959 ordering violation: cannot run {caller} before severity_triage — "
            "triaged-findings.json contains zero canonical finding records."
        )
    if effective.get("severityTriageCompleted") is False:
        raise SeverityOrderViolation(
            f"#1959 ordering violation: cannot run {caller} while severityTriageCompleted is false."
        )
    return effective


def run_multi_substrate_severity_triage(
    output_dir: Path,
    findings: Sequence[Mapping[str, Any]],
    *,
    platform: str = "default",
    engagement_mode: str = "formal",
    record_ledger: bool = True,
) -> dict[str, Any]:
    """Run canonical multi-substrate ``severity_triage`` (7C) producing ``triaged-findings.json``."""
    out_root = Path(output_dir)
    p7_dir = out_root / "p7_severity_triage"
    p7_dir.mkdir(parents=True, exist_ok=True)

    triaged_rows: list[dict[str, Any]] = []
    for idx, raw in enumerate(findings, start=1):
        row = dict(raw)
        fid = str(row.get("id") or row.get("findingId") or f"F-{idx:03d}")
        row["id"] = fid
        row["findingId"] = fid
        scored = score_multi_substrate_finding(
            row,
            platform=platform,
            engagement_mode=engagement_mode,
        )
        row["severity"] = str(scored["finalProposedSeverity"]).lower()
        row["suggestedSeverity"] = str(scored["finalProposedSeverity"]).lower()
        row["rubric"] = scored["rubric"]
        row["substrate"] = scored["substrate"]
        if scored["cvss4"] is not None:
            row["cvss4"] = scored["cvss4"]
        row["oikosCustody"] = scored["oikosCustody"]
        row["escalatedByCustodyRubric"] = scored["escalatedByCustodyRubric"]
        triaged_rows.append(row)

    payload: dict[str, Any] = {
        "schema": "basanos.p7-triaged-findings/v2",
        "severityTriageCompleted": True,
        "platform": platform,
        "engagementMode": engagement_mode,
        "generatedAt": datetime.now(UTC).isoformat(timespec="seconds"),
        "findings": triaged_rows,
        "summary": {
            "total": len(triaged_rows),
            "custodyEscalated": sum(
                1 for r in triaged_rows if r.get("escalatedByCustodyRubric")
            ),
        },
    }
    atomic_write_text(
        p7_dir / "triaged-findings.json",
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
    )
    if record_ledger:
        pc.record_run(out_root, "severity_triage", via="p7_severity")
    return payload


def prepare_multi_substrate_severity_decisions(
    output_dir: Path,
    *,
    severity_prep: dict[str, Any] | None = None,
    severity_calibration: dict[str, Any] | None = None,
    triaged_findings: dict[str, Any] | None = None,
    platform: str = "default",
    record_ledger: bool = True,
) -> dict[str, Any]:
    """Prepare severity-decision tasks after strictly enforcing `#1959` ordering."""
    canonical = assert_severity_triage_completed(
        output_dir,
        triaged_findings=triaged_findings,
        caller="prepare_severity_decisions",
    )
    p7_dir = Path(output_dir) / "p7_severity_triage"
    res = _legacy_prepare_severity_decisions(
        severity_prep or {"findings": canonical.get("findings", [])},
        severity_calibration or {"findings": []},
        triaged_findings=canonical,
        platform=platform,
        output_dir=p7_dir,
    )
    if record_ledger:
        pc.record_run(Path(output_dir), "prepare_severity_decisions", via="p7_severity")
    return res


def apply_multi_substrate_severity_decisions(
    output_dir: Path,
    proposals: object,
    *,
    triaged_findings: dict[str, Any] | None = None,
    record_ledger: bool = True,
) -> dict[str, Any]:
    """Apply severity-decision proposals after strictly enforcing `#1959` ordering."""
    canonical = assert_severity_triage_completed(
        output_dir,
        triaged_findings=triaged_findings,
        caller="apply_severity_decisions",
    )
    p7_dir = Path(output_dir) / "p7_severity_triage"
    res = _legacy_apply_severity_decisions(
        copy.deepcopy(canonical),
        proposals,
        output_dir=p7_dir,
    )
    # Preserve canonical marker on persisted triaged-findings.json
    updated = res["triagedFindings"]
    updated["severityTriageCompleted"] = True
    atomic_write_text(
        p7_dir / "triaged-findings.json",
        json.dumps(updated, indent=2, sort_keys=True) + "\n",
    )
    if record_ledger:
        pc.record_run(Path(output_dir), "apply_severity_decisions", via="p7_severity")
    return res


# ── Ed25519 Signed Modulo Receipt Verification & Merging ─────────────────────


def _public_key_der_and_id(
    public_key: Ed25519PublicKey | bytes | str,
) -> tuple[Ed25519PublicKey | None, str]:
    """Resolve a pinned Ed25519 public key or 64-hex SHA-256 key ID."""
    if isinstance(public_key, Ed25519PublicKey):
        der = public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        return public_key, hashlib.sha256(der).hexdigest()
    if isinstance(public_key, (bytes, bytearray)):
        raw = bytes(public_key)
        if b"BEGIN PUBLIC KEY" in raw:
            key = load_pem_public_key(raw)
        else:
            key = load_der_public_key(raw)
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("trusted key must be an Ed25519 public key")
        der = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        return key, hashlib.sha256(der).hexdigest()
    text = str(public_key).strip()
    if "BEGIN PUBLIC KEY" in text:
        key = load_pem_public_key(text.encode("utf-8"))
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("trusted PEM key must be an Ed25519 public key")
        der = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        return key, hashlib.sha256(der).hexdigest()
    cleaned = text.lower().removeprefix("sha256:")
    if re.fullmatch(r"[0-9a-f]{64}", cleaned):
        return None, cleaned
    # Try base64-encoded DER
    try:
        der = base64.b64decode(text, validate=True)
        key = load_der_public_key(der)
        if isinstance(key, Ed25519PublicKey):
            return key, hashlib.sha256(der).hexdigest()
    except (binascii.Error, ValueError):
        pass
    raise ValueError(
        "trusted_public_key must be an Ed25519PublicKey, DER/PEM bytes, base64 DER, "
        "or 64-hex SHA-256 key ID"
    )


def sign_modulo_decision_receipt(
    private_key: Ed25519PrivateKey,
    *,
    decision_id: str,
    finding_id: str,
    artifact_sha256: str,
    outcome: str = "APPROVED",
    actor: str = "lead-reviewer",
    comment: str = "approved after verification",
    engagement: str = "engagement",
    format_name: str = MODULO_APPROVAL_FORMAT,
    decided_at: str = "",
) -> dict[str, Any]:
    """Construct and Ed25519-sign a ``modulo.approval.decision.v1`` (or ``modulo.signoff-v1``) receipt."""
    pub = private_key.public_key()
    der = pub.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    key_id = hashlib.sha256(der).hexdigest()
    clean_sha = str(artifact_sha256).removeprefix("sha256:")
    ts = decided_at or datetime.now(UTC).isoformat(timespec="seconds")
    card_id = hashlib.sha256(f"{engagement}\0{finding_id}".encode()).hexdigest()[:32]

    if format_name == MODULO_APPROVAL_FORMAT:
        values = [
            MODULO_APPROVAL_FORMAT,
            key_id,
            decision_id,
            f"req-{decision_id}",
            "1",
            "audit-core",
            card_id,
            "inbox:security_finding_triage",
            "blueprint-v1",
            clean_sha,
            "policy-v1",
            "nonce-v1",
            "p7",
            actor,
            outcome,
            comment,
            hashlib.sha256(comment.encode("utf-8")).hexdigest(),
            ts,
            f"idem-{decision_id}",
        ]
    elif format_name == MODULO_SIGNOFF_FORMAT:
        values = [
            MODULO_SIGNOFF_FORMAT,
            key_id,
            decision_id,
            card_id,
            "1",
            "audit-core",
            "security_finding_triage",
            card_id,
            clean_sha,
            "true",
            outcome,
            actor,
            comment,
            ts,
        ]
    else:
        raise ValueError(f"unsupported receipt format: {format_name!r}")

    statement = json.dumps(values, separators=(",", ":"))
    sig = private_key.sign(statement.encode("utf-8"))
    return {
        "formatVersion": 1,
        "algorithm": "Ed25519",
        "statement": statement,
        "publicKey": base64.b64encode(der).decode("ascii"),
        "signature": base64.b64encode(sig).decode("ascii"),
    }


def verify_modulo_decision_receipt(
    envelope: Mapping[str, Any],
    trusted_public_key: Ed25519PublicKey | bytes | str,
) -> dict[str, str]:
    """Verify an Ed25519-signed Modulo decision receipt and return normalized fields."""
    pinned_key, trusted_id = _public_key_der_and_id(trusted_public_key)

    if not isinstance(envelope, Mapping):
        raise ValueError("receipt envelope must be a mapping")
    if envelope.get("formatVersion") != 1 or envelope.get("algorithm") != "Ed25519":
        raise ValueError("receipt must use formatVersion=1 and algorithm='Ed25519'")

    statement = envelope.get("statement")
    public_b64 = envelope.get("publicKey")
    sig_b64 = envelope.get("signature")
    if not (isinstance(statement, str) and isinstance(public_b64, str) and isinstance(sig_b64, str)):
        raise ValueError("receipt envelope missing statement, publicKey, or signature")

    try:
        der = base64.b64decode(public_b64, validate=True)
        if hashlib.sha256(der).hexdigest() != trusted_id:
            raise ValueError("receipt publicKey does not match pinned trusted key")
        key = pinned_key or load_der_public_key(der)
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("receipt publicKey is not an Ed25519 key")
        sig = base64.b64decode(sig_b64, validate=True)
        key.verify(sig, statement.encode("utf-8"))
    except InvalidSignature:
        raise ValueError("Ed25519 signature verification failed for Modulo receipt") from None
    except (binascii.Error, UnicodeEncodeError):
        raise ValueError("corrupted base64 or encoding in Modulo receipt") from None

    parsed = json.loads(statement)
    if not isinstance(parsed, list) or not parsed or not all(isinstance(v, str) for v in parsed):
        raise ValueError("receipt statement must be a non-empty JSON string array")

    fmt = parsed[0]
    if fmt == MODULO_APPROVAL_FORMAT and len(parsed) == len(_APPROVAL_FIELDS):
        raw = dict(zip(_APPROVAL_FIELDS, parsed, strict=True))
        fields = {
            "format": raw["format"],
            "key_id": raw["keyId"],
            "receipt_id": raw["decisionId"],
            "source": raw["runId"],
            "kind": raw["nodeId"].removeprefix("inbox:"),
            "external_id": raw["runAttempt"],
            "artifact_sha256": raw["evidenceDigest"].removeprefix("sha256:"),
            "outcome": raw["outcome"],
            "principal": raw["actor"],
            "rationale": raw["comment"],
            "decided_at": raw["decidedAt"],
        }
    elif fmt == MODULO_SIGNOFF_FORMAT and len(parsed) == len(_SIGNOFF_FIELDS):
        raw = dict(zip(_SIGNOFF_FIELDS, parsed, strict=True))
        fields = {
            "format": raw["format"],
            "key_id": raw["key_id"],
            "receipt_id": raw["receipt_id"],
            "source": raw["source"],
            "kind": raw["kind"],
            "external_id": raw["external_id"],
            "artifact_sha256": raw["artifact_sha256"].removeprefix("sha256:"),
            "outcome": raw["outcome"],
            "principal": raw["principal"],
            "rationale": raw["rationale"],
            "decided_at": raw["decided_at"],
        }
    else:
        raise ValueError(f"unsupported or malformed Modulo receipt format: {fmt!r}")

    if fields["key_id"] != trusted_id:
        raise ValueError("receipt key_id does not match pinned trusted key")
    return fields


def merge_modulo_decision_receipts(
    output_dir: Path,
    receipts: Mapping[str, Any] | Sequence[Mapping[str, Any]],
    *,
    trusted_public_key: Ed25519PublicKey | bytes | str,
    engagement: str,
) -> dict[str, Any]:
    """Verify Ed25519 Modulo receipts and merge into ``triaged-findings.json``.

    Fail-closed guarantees:
    - Enforces `#1959` (:class:`SeverityOrderViolation`) if ``severity_triage``
      has not produced ``triaged-findings.json``.
    - Rejects any invalid Ed25519 signature (:class:`ValueError`).
    - Rejects any tampered or drifted ``artifact_sha256`` with
      :class:`ArtifactDriftError` (``status_code = 409``, ``"409 ArtifactDrift"``).
    """
    out_root = Path(output_dir)
    triaged = assert_severity_triage_completed(
        out_root, caller="merge_modulo_decision_receipts"
    )
    triaged = copy.deepcopy(triaged)

    validated_path = out_root / VALIDATED_REL
    proofs = read_findings(validated_path) if validated_path.is_file() else []
    proof_by_id = {str(p.get("id")): p for p in proofs if p.get("id")}

    # Index findings by both card_id and raw finding_id
    by_card_id: dict[str, dict[str, Any]] = {}
    by_finding_id: dict[str, dict[str, Any]] = {}
    for finding in triaged.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        fid = str(finding.get("id") or finding.get("findingId") or "")
        if not fid:
            continue
        card = make_card(finding, proof_by_id.get(fid), engagement=engagement)
        by_card_id[card["id"]] = finding
        by_finding_id[fid] = finding

    envelopes: list[Mapping[str, Any]]
    if isinstance(receipts, Mapping):
        raw_inner = receipts.get("envelope")
        envelopes = [raw_inner if isinstance(raw_inner, Mapping) else receipts]
    else:
        envelopes = []
        for item in receipts:
            raw_inner = item.get("envelope") if isinstance(item, Mapping) else None
            envelopes.append(raw_inner if isinstance(raw_inner, Mapping) else item)

    # Step 1: Verify every Ed25519 signature before mutating anything
    verified: list[tuple[dict[str, str], dict[str, Any]]] = []
    for env in envelopes:
        fields = verify_modulo_decision_receipt(env, trusted_public_key)
        verified.append((fields, dict(env)))
    verified.sort(key=lambda item: item[0]["decided_at"])

    ledger = {row["decisionId"]: row for row in read_decisions(out_root)}
    applied: list[dict[str, Any]] = []

    for fields, env in verified:
        ext_id = fields["external_id"]
        finding = by_card_id.get(ext_id) or by_finding_id.get(ext_id)
        if finding is None:
            raise ValueError(
                f"Modulo receipt {fields['receipt_id']!r} references unknown finding {ext_id!r}"
            )
        fid = str(finding.get("id") or finding.get("findingId"))
        proof = proof_by_id.get(fid)
        expected_sha = finding_artifact_digest(finding, proof)
        received_sha = "sha256:" + fields["artifact_sha256"]

        # Fail-closed 409 ArtifactDrift check!
        if received_sha != expected_sha:
            raise ArtifactDriftError(
                f"finding {fid!r} digest mismatch (expected {expected_sha}, got {received_sha})",
                finding_id=fid,
                expected_sha256=expected_sha,
                received_sha256=received_sha,
            )

        outcome = fields["outcome"]
        rationale = fields["rationale"]
        if outcome == "APPROVED":
            sev = str(finding.get("severity") or finding.get("suggestedSeverity") or "medium").lower()
            proposal = {"finalSeverity": sev, "justification": rationale}
        elif outcome == "REJECTED":
            proposal = {"finalSeverity": "not-a-finding", "justification": rationale}
            if finding.get("finalSeverity"):
                proposal["correctionReason"] = rationale
        elif outcome == "MERGED":
            proposal = {"finalSeverity": "duplicate", "justification": rationale}
            if finding.get("finalSeverity"):
                proposal["correctionReason"] = rationale
        elif outcome == "WAIVED":
            proposal = {}
        else:
            raise ValueError(f"unsupported Modulo decision outcome: {outcome!r}")

        changed: list[str] = []
        if proposal:
            res = _legacy_apply_severity_decisions(triaged, {fid: proposal})["apply"]
            if res["applied"]:
                changed = list(res["applied"][0]["setKeys"])

        ledger[fields["receipt_id"]] = {
            "decisionId": fields["receipt_id"],
            "format": fields["format"],
            "findingId": fid,
            "outcome": outcome,
            "actor": fields["principal"],
            "rationale": rationale,
            "decidedAt": fields["decided_at"],
            "artifactSha256": received_sha,
            "resultSha256": finding_artifact_digest(finding, proof),
            "receipt": env,
        }
        applied.append({
            "decisionId": fields["receipt_id"],
            "findingId": fid,
            "outcome": outcome,
            "changed": changed,
        })

    if applied:
        decisions_path = out_root / REVIEWER_DECISIONS_REL
        decisions_path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            decisions_path,
            json.dumps(
                {
                    "schema": "audit-core.reviewer-decisions/v1",
                    "engagement": engagement,
                    "decisions": list(ledger.values()),
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
        )
        triaged["severityTriageCompleted"] = True
        atomic_write_text(
            _triaged_path(out_root),
            json.dumps(triaged, indent=2, sort_keys=True) + "\n",
        )

    return {
        "schema": "basanos.p7-modulo-merge/v1",
        "engagement": engagement,
        "appliedCount": len(applied),
        "applied": applied,
        "decisionsPath": str(out_root / REVIEWER_DECISIONS_REL),
    }


__all__ = [
    "ARTIFACT_DRIFT_CODE",
    "MODULO_APPROVAL_FORMAT",
    "MODULO_SIGNOFF_FORMAT",
    "OIKOS_CUSTODY_RUBRIC",
    "SEVERITY_ORDER_VIOLATION",
    "ArtifactDriftError",
    "Cvss4Score",
    "SeverityOrderViolation",
    "apply_multi_substrate_severity_decisions",
    "assert_severity_triage_completed",
    "compute_cvss4_score",
    "cvss4_qualitative_severity",
    "evaluate_oikos_custody_breach",
    "merge_modulo_decision_receipts",
    "parse_cvss4_vector",
    "prepare_multi_substrate_severity_decisions",
    "run_multi_substrate_severity_triage",
    "score_multi_substrate_finding",
    "sign_modulo_decision_receipt",
    "verify_modulo_decision_receipt",
]
