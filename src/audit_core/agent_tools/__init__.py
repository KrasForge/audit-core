"""Phase-scoped surgical agentic lenses, spec crosswalk, variant sweep & fork-delta."""

from audit_core.agent_tools.cpg_lens import cpg_slice, guard_chain_inspect
from audit_core.agent_tools.envelope import strip_control_chars, wrap_untrusted_code
from audit_core.agent_tools.fork_delta import run_multi_language_fork_delta
from audit_core.agent_tools.layout_lens import (
    FieldLayout,
    StructLayout,
    compare_struct_layouts,
    macro_and_layout_expand,
    parse_c_structs,
    parse_rust_structs,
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

__all__ = [
    "ExtractedQuantity",
    "FieldLayout",
    "HandlerRecord",
    "StructLayout",
    "compare_struct_layouts",
    "cpg_slice",
    "crosswalk_for_spec_reconstruction",
    "crosswalk_to_spec_drift_findings",
    "extract_quantities",
    "guard_chain_inspect",
    "macro_and_layout_expand",
    "parse_c_structs",
    "parse_rust_structs",
    "run_multi_language_fork_delta",
    "safe_eval_numeric_expr",
    "semantic_variant_sweep",
    "spec_claim_crosswalk",
    "strip_control_chars",
    "wrap_untrusted_code",
]
