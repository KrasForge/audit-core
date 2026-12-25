"""Phase 0 — Scoping (EVM + ADR-0015 multi-substrate scoping, SBOM, provenance, airgap KB)."""

from audit_core.substrates.airgap_kb import (
    AirgapKnowledgeBase,
    CustodyLatticeViolation,
    init_engagement_airgap_kb,
)
from audit_core.substrates.provenance import (
    PROVENANCE_DRIFT,
    verify_binary_reproducibility,
    verify_multi_substrate_provenance,
    verify_oci_image_provenance,
)
from audit_core.substrates.scoping import (
    run_multi_substrate_sbom,
    run_multi_substrate_scope_recon,
)

__all__ = [
    "AirgapKnowledgeBase",
    "CustodyLatticeViolation",
    "PROVENANCE_DRIFT",
    "init_engagement_airgap_kb",
    "run_multi_substrate_sbom",
    "run_multi_substrate_scope_recon",
    "verify_binary_reproducibility",
    "verify_multi_substrate_provenance",
    "verify_oci_image_provenance",
]
