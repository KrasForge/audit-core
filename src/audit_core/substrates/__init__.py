"""``basanos.substrate-v1`` multi-substrate adapters, scoping, provenance, and airgap KB."""

from audit_core.substrates.airgap_kb import (
    CUSTODY_ENGAGEMENT_AIRGAP,
    AirgapKnowledgeBase,
    CustodyLatticeViolation,
    Inv01Span,
    init_engagement_airgap_kb,
)
from audit_core.substrates.app_service import AppServiceAdapter
from audit_core.substrates.evm_protocol import EvmProtocolAdapter
from audit_core.substrates.infra_policy import InfraPolicyAdapter
from audit_core.substrates.protocol import (
    ALL_SUBSTRATE_IDS,
    SUBSTRATE_PROTOCOL_VERSION,
    TARGET_PROFILE_SCHEMA_V2,
    MultiSubstrateTargetProfile,
    SubstrateAdapter,
    SubstrateDetection,
    SubstrateId,
    SubstrateRegistry,
    TargetProfileSignals,
    UnknownSubstrateError,
    normalize_target_profile,
    parse_substrate_id,
)
from audit_core.substrates.provenance import (
    PROVENANCE_DRIFT,
    ProvenanceCheckResult,
    verify_binary_reproducibility,
    verify_multi_substrate_provenance,
    verify_oci_image_provenance,
    verify_slsa_attestation,
)
from audit_core.substrates.scoping import (
    EXCLUDED_DIRS,
    DependencyRecord,
    MultiSubstrateScope,
    collect_multi_substrate_dependencies,
    is_excluded_path,
    run_multi_substrate_sbom,
    run_multi_substrate_scope_recon,
)
from audit_core.substrates.supply_chain import SupplyChainAdapter
from audit_core.substrates.systems_native import SystemsNativeAdapter


def default_registry() -> SubstrateRegistry:
    """Return a :class:`SubstrateRegistry` populated with all 5 concrete adapters."""
    reg = SubstrateRegistry()
    reg.register(EvmProtocolAdapter())
    reg.register(SystemsNativeAdapter())
    reg.register(AppServiceAdapter())
    reg.register(InfraPolicyAdapter())
    reg.register(SupplyChainAdapter())
    return reg


__all__ = [
    "ALL_SUBSTRATE_IDS",
    "AirgapKnowledgeBase",
    "AppServiceAdapter",
    "CUSTODY_ENGAGEMENT_AIRGAP",
    "CustodyLatticeViolation",
    "DependencyRecord",
    "EXCLUDED_DIRS",
    "EvmProtocolAdapter",
    "InfraPolicyAdapter",
    "Inv01Span",
    "MultiSubstrateScope",
    "MultiSubstrateTargetProfile",
    "PROVENANCE_DRIFT",
    "ProvenanceCheckResult",
    "SUBSTRATE_PROTOCOL_VERSION",
    "SubstrateAdapter",
    "SubstrateDetection",
    "SubstrateId",
    "SubstrateRegistry",
    "SupplyChainAdapter",
    "SystemsNativeAdapter",
    "TARGET_PROFILE_SCHEMA_V2",
    "TargetProfileSignals",
    "UnknownSubstrateError",
    "collect_multi_substrate_dependencies",
    "default_registry",
    "init_engagement_airgap_kb",
    "is_excluded_path",
    "normalize_target_profile",
    "parse_substrate_id",
    "run_multi_substrate_sbom",
    "run_multi_substrate_scope_recon",
    "verify_binary_reproducibility",
    "verify_multi_substrate_provenance",
    "verify_oci_image_provenance",
    "verify_slsa_attestation",
]
