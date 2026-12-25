"""Phase-scoped surgical agentic lenses, spec crosswalk, variant sweep, coverage/oracle/Laplace/ddmin tools."""

from audit_core.agent_tools.coverage_diagnose import (
    HandlerCoverageRow,
    MultiSubstrateCoverage,
    coverage_blocker_diagnose,
    grade_multi_substrate_coverage,
    parse_coverage_py_json,
    parse_jacoco_xml,
    parse_llvm_cov_json,
    synthesize_guard_witness,
)
from audit_core.agent_tools.cpg_lens import cpg_slice, guard_chain_inspect
from audit_core.agent_tools.differential_oracle import (
    TargetOutcome,
    differential_oracle_probe,
    float_ulp_distance,
)
from audit_core.agent_tools.envelope import strip_control_chars, wrap_untrusted_code
from audit_core.agent_tools.fork_delta import run_multi_language_fork_delta
from audit_core.agent_tools.laplace_bridge import (
    HOST_EGRESS_VIOLATION,
    SIGNATURE_UNK_DEADDROP,
    SUPPORTED_FAULTS,
    FaultScheduleConfig,
    detonate_supply_chain_package,
    fault_schedule_probe,
    laplace_trace_inspect,
    summarize_syscalls,
)
from audit_core.agent_tools.layout_lens import (
    FieldLayout,
    StructLayout,
    compare_struct_layouts,
    macro_and_layout_expand,
    parse_c_structs,
    parse_rust_structs,
)
from audit_core.agent_tools.monitor_dryrun import (
    MONITOR_DRYRUN_SCHEMA,
    monitor_dryrun_replay,
    monitor_matches_trace,
)
from audit_core.agent_tools.spec_crosswalk import (
    ExtractedQuantity,
    crosswalk_for_spec_reconstruction,
    crosswalk_to_spec_drift_findings,
    extract_quantities,
    safe_eval_numeric_expr,
    spec_claim_crosswalk,
)
from audit_core.agent_tools.variant_sweep import HandlerRecord, semantic_variant_sweep
from audit_core.agent_tools.witness_minimize import (
    SUPPORTED_WITNESS_KINDS,
    ddmin,
    witness_minimize,
)

__all__ = [
    "ExtractedQuantity",
    "FaultScheduleConfig",
    "FieldLayout",
    "HOST_EGRESS_VIOLATION",
    "HandlerCoverageRow",
    "HandlerRecord",
    "MONITOR_DRYRUN_SCHEMA",
    "MultiSubstrateCoverage",
    "SIGNATURE_UNK_DEADDROP",
    "SUPPORTED_FAULTS",
    "SUPPORTED_WITNESS_KINDS",
    "StructLayout",
    "TargetOutcome",
    "compare_struct_layouts",
    "coverage_blocker_diagnose",
    "cpg_slice",
    "crosswalk_for_spec_reconstruction",
    "crosswalk_to_spec_drift_findings",
    "ddmin",
    "detonate_supply_chain_package",
    "differential_oracle_probe",
    "extract_quantities",
    "fault_schedule_probe",
    "float_ulp_distance",
    "grade_multi_substrate_coverage",
    "guard_chain_inspect",
    "laplace_trace_inspect",
    "macro_and_layout_expand",
    "monitor_dryrun_replay",
    "monitor_matches_trace",
    "parse_c_structs",
    "parse_coverage_py_json",
    "parse_jacoco_xml",
    "parse_llvm_cov_json",
    "parse_rust_structs",
    "run_multi_language_fork_delta",
    "safe_eval_numeric_expr",
    "semantic_variant_sweep",
    "spec_claim_crosswalk",
    "strip_control_chars",
    "summarize_syscalls",
    "synthesize_guard_witness",
    "witness_minimize",
    "wrap_untrusted_code",
]
