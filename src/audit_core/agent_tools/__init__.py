"""Phase-scoped surgical agentic lenses and multi-language fork-delta (`BASANOS-221`..`223`)."""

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

__all__ = [
    "FieldLayout",
    "StructLayout",
    "compare_struct_layouts",
    "cpg_slice",
    "guard_chain_inspect",
    "macro_and_layout_expand",
    "parse_c_structs",
    "parse_rust_structs",
    "run_multi_language_fork_delta",
    "strip_control_chars",
    "wrap_untrusted_code",
]
