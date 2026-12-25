"""``hw_rtl`` Code Property Graph & RTLIL/SystemVerilog/Verilog extractor (ADR-0018 / MORPHE-103).

Lowers synthesizable SystemVerilog (``.sv``, ``.svh``), Verilog (``.v``, ``.vh``),
and Yosys RTLIL (``.il``, ``.rtlil``) designs into the frozen 10-table
``basanos.facts-v1`` schema:
- Modules, parameters, ports, clock/reset nets, and bus interfaces.
- ``always_ff`` / ``always @(posedge ...)`` sequential blocks, ``always_comb`` /
  ``always @*`` combinational blocks, continuous ``assign`` statements, and
  RTLIL cells/processes.
- Signal data-dependence edges (sequential, combinational, clock-domain crossing,
  async-reset driver, MMIO read/write mux, and rare-trigger comparator cones).
- FSM state registers, MMIO decode trees, lock-bit enforcement predicates,
  secret/key registers, and debug/JTAG/UART/DMA sinks.
- Body-less ``skeleton.json`` (``rtl_hierarchy_and_ports``) with every untrusted
  third-party IP RTL declaration wrapped in ``<untrusted_ip_rtl sha256="...">``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from audit_core.agent_tools.envelope import strip_control_chars, wrap_untrusted_ip_rtl
from audit_core.facts.schema import FactBundle

RTL_EXTENSIONS: tuple[str, ...] = (".sv", ".svh", ".v", ".vh", ".il", ".rtlil")

_SKIP_DIRS = frozenset({
    "third_party", "vendor", "node_modules", ".git", "target", "build",
    "dist", ".venv", "venv", "obj_dir", "sim_build",
})

_SV_KEYWORDS = frozenset({
    "module", "endmodule", "input", "output", "inout", "wire", "reg", "logic",
    "bit", "byte", "int", "integer", "signed", "unsigned", "parameter",
    "localparam", "typedef", "enum", "struct", "packed", "always", "always_ff",
    "always_comb", "always_latch", "assign", "begin", "end", "if", "else",
    "case", "casex", "casez", "endcase", "default", "for", "while", "generate",
    "endgenerate", "genvar", "posedge", "negedge", "or", "and", "not", "xor",
    "function", "endfunction", "task", "endtask", "return", "assert", "property",
    "cover", "assume", "disable", "iff", "initial", "final", "local", "static",
    "automatic", "const", "void", "import", "package", "endpackage",
})

_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")
_MODULE_RE = re.compile(
    r"\bmodule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:#\s*\(([^;]*?)\))?\s*\(([^;]*?)\)\s*;",
    re.DOTALL,
)
_MODULE_NO_PORTS_RE = re.compile(
    r"\bmodule\s+([A-Za-z_][A-Za-z0-9_]*)\s*;",
)
_ENDMODULE_RE = re.compile(r"\bendmodule\b")
_PORT_DECL_RE = re.compile(
    r"\b(input|output|inout)\b\s*(?:(?:wire|reg|logic|signed|unsigned)\s+)*"
    r"(?:\[\s*([^:\]]+)\s*:\s*([^\]]+)\s*\]\s*)?([A-Za-z_][A-Za-z0-9_]*)",
)
_SIGNAL_DECL_RE = re.compile(
    r"^\s*(?:(?:input|output|inout)\s+)?(logic|reg|wire|bit)\b\s*"
    r"(?:(?:signed|unsigned)\s+)*"
    r"(?:\[\s*([^:\]]+)\s*:\s*([^\]]+)\s*\]\s*)?"
    r"([A-Za-z_][A-Za-z0-9_]*(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)*)",
    re.MULTILINE,
)
_ENUM_TYPEDEF_RE = re.compile(
    r"\btypedef\s+enum\b[^\{]*\{([^}]*)\}\s*([A-Za-z_][A-Za-z0-9_]*)\s*;",
    re.DOTALL,
)
_PARAM_DECL_RE = re.compile(
    r"\b(parameter|localparam)\b[^=;]*\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^,;)]+)",
)
_ALWAYS_FF_RE = re.compile(
    r"\b(always_ff|always)\s*@\s*\(([^)]+)\)",
)
_ALWAYS_COMB_RE = re.compile(
    r"\b(?:always_comb|always\s*@\s*(?:\(\s*\*\s*\)|\*))\b",
)
_ASSIGN_RE = re.compile(
    r"\bassign\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*\[[^\]]*\])?\s*=\s*([^;]+);",
)
_STMT_ASSIGN_RE = re.compile(
    r"([A-Za-z_][A-Za-z0-9_]*)(?:\s*\[[^\]]*\])?\s*(<=|(?<![=!<>])=(?!=))\s*([^;]+);",
)
_SENS_EDGE_RE = re.compile(r"\b(posedge|negedge)\s+([A-Za-z_][A-Za-z0-9_]*)")
_HEX_LITERAL_RE = re.compile(r"(?:(\d+)'([hHbBdDoO])([0-9a-fA-F_xXzZ]+)|0x([0-9a-fA-F_]+))")
_CASE_RE = re.compile(r"\b(?:unique\s+|priority\s+)?case[xz]?\s*\(\s*([^)]+)\s*\)")
_IF_COND_RE = re.compile(r"\bif\s*\(([^)]+)\)")
_INSTANCE_RE = re.compile(
    r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:#\s*\([^;]*?\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(([^;]*?)\)\s*;",
    re.MULTILINE | re.DOTALL,
)
_NAMED_CONN_RE = re.compile(r"\.([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*([^)]+)\s*\)")

# Semantic name heuristics for hardware security classification
_CLK_NAME_RE = re.compile(r"(?:^|_)clk(?:$|_)|clock", re.IGNORECASE)
_RST_NAME_RE = re.compile(r"(?:^|_)rst(?:_?n)?(?:$|_)|reset", re.IGNORECASE)
_SECRET_NAME_RE = re.compile(
    r"(?:aes|cipher|crypto|otp|huk|root|master|secret|priv|kdf|hmac|sha)_?key"
    r"|(?:^|_)key_(?:reg|buf|slice|word|data|mem|vault|ram|state)"
    r"|(?:^|_)secret(?:_|$)|(?:^|_)otp_secret",
    re.IGNORECASE,
)
_DEBUG_SINK_RE = re.compile(
    r"(?:jtag|uart|debug|dbg|trace|tdo|dmi|swd|status_bus|status_out|diag_out|tx_data|mmio_rdata|rdata|s_axi_rdata|prdata)",
    re.IGNORECASE,
)
_UNPRIV_INPUT_RE = re.compile(
    r"(?:scratch|unpriv|user_reg|mmio_wdata|wdata|pwdata|s_axi_wdata|csr_wdata|rx_data|cmd_reg|knock)",
    re.IGNORECASE,
)
_LOCK_NAME_RE = re.compile(
    r"(?:lock|locked|fuse_lock|otp_lock|cfg_lock|boot_lock|write_lock|pmp_lock)",
    re.IGNORECASE,
)
_LOCKABLE_CSR_RE = re.compile(
    r"(?:fuse|otp|boot_cfg|sec_cfg|pmp_cfg|trustzone|tz_cfg|root_cfg|key_cfg|debug_disable|jtag_disable|ctrl_sec)",
    re.IGNORECASE,
)
_FSM_NAME_RE = re.compile(r"(?:^|_)(?:fsm_)?state(?:_q|_r|_reg|_next|_d)?(?:$|_)", re.IGNORECASE)
_MMIO_ADDR_RE = re.compile(r"(?:addr|paddr|awaddr|araddr|reg_addr|csr_addr|offset)", re.IGNORECASE)
_SYNC_2FF_NAME_RE = re.compile(r"(?:sync|ff|meta|stage|d1|d2|q1|q2|cdc_sync)", re.IGNORECASE)
_GRAY_NAME_RE = re.compile(r"(?:gray|bin2gray|gray2bin|gptr|gray_ptr)", re.IGNORECASE)
_FIFO_NAME_RE = re.compile(r"(?:async_fifo|cdc_fifo|fifo_wr|fifo_rd|afifo)", re.IGNORECASE)
_PRIV_GUARD_RE = re.compile(
    r"(?:priv_mode|is_priv|supervisor|machine_mode|sec_mode|auth_ok|debug_auth|life_cycle_rma|tz_secure)",
    re.IGNORECASE,
)


def _strip_sv_comments(text: str) -> str:
    """Replace // and /* */ comments with spaces while preserving line numbers."""
    def _repl_block(m: re.Match[str]) -> str:
        return "\n" * m.group(0).count("\n")

    no_block = re.sub(r"/\*.*?\*/", _repl_block, text, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", no_block)


def _eval_width(msb_raw: str | None, lsb_raw: str | None, params: Mapping[str, int]) -> int:
    if msb_raw is None or lsb_raw is None:
        return 1

    def _eval_expr(expr: str) -> int | None:
        s = expr.strip()
        for pname, pval in sorted(params.items(), key=lambda kv: -len(kv[0])):
            s = re.sub(rf"\b{re.escape(pname)}\b", str(pval), s)
        if re.fullmatch(r"[0-9+\-*/\s()]+", s):
            try:
                return int(eval(s, {"__builtins__": {}}, {}))  # noqa: S307
            except Exception:
                return None
        return None

    msb = _eval_expr(msb_raw)
    lsb = _eval_expr(lsb_raw)
    if msb is not None and lsb is not None:
        return max(1, abs(msb - lsb) + 1)
    # Symbolic parameterized vector like [WIDTH-1:0] is multi-bit
    return 32


def _extract_identifiers(expr: str, known_signals: set[str]) -> list[str]:
    # Remove Verilog sized numeric literals like 32'hDEADBEEF before extracting idents
    cleaned = _HEX_LITERAL_RE.sub(" ", expr)
    out: list[str] = []
    seen: set[str] = set()
    for m in _IDENT_RE.finditer(cleaned):
        ident = m.group(1)
        if ident in _SV_KEYWORDS:
            continue
        if known_signals and ident not in known_signals:
            continue
        if ident not in seen:
            seen.add(ident)
            out.append(ident)
    return out


def _is_rare_magic_literal(cond: str) -> tuple[bool, str]:
    """Detect rare magic-value comparison (e.g. ``== 32'hDEADBEEF`` or >= 16-bit non-trivial literal)."""
    if "==" not in cond:
        return False, ""
    for m in _HEX_LITERAL_RE.finditer(cond):
        if m.group(4):
            raw_hex = m.group(4).replace("_", "")
            val = int(raw_hex, 16)
            width = max(len(raw_hex) * 4, val.bit_length())
            lit = f"0x{raw_hex}"
        else:
            width = int(m.group(1))
            base_ch = m.group(2).lower()
            digits = m.group(3).replace("_", "")
            if any(c in "xzXZ" for c in digits):
                continue
            base = {"h": 16, "b": 2, "d": 10, "o": 8}[base_ch]
            val = int(digits, base)
            lit = m.group(0)
        # Non-trivial rare magic knock: >= 16-bit literal that is not 0, 1, all-ones, or small power of 2
        if width >= 16 and val not in (0, 1, (1 << width) - 1) and bin(val).count("1") >= 4:
            return True, lit
    return False, ""


def _find_block_end(text: str, start_pos: int) -> int:
    """Find the end of a SystemVerilog block starting after ``always_ff (...)`` or ``always_comb``."""
    rest = text[start_pos:]
    ws_m = re.match(r"\s*", rest)
    idx = start_pos + (ws_m.end() if ws_m else 0)
    if text[idx : idx + 5] == "begin" and (idx + 5 >= len(text) or not text[idx + 5].isalnum()):
        depth = 0
        for tok in re.finditer(r"\b(begin|end)\b", text[idx:]):
            if tok.group(1) == "begin":
                depth += 1
            else:
                depth -= 1
                if depth == 0:
                    return idx + tok.end()
        return len(text)
    semi = text.find(";", idx)
    return semi + 1 if semi >= 0 else len(text)


@dataclass
class RtlSignal:
    name: str
    module: str
    file: str
    line: int
    width: int = 1
    direction: str = "internal"  # input | output | inout | internal
    kind: str = "logic"
    clock_domains: set[str] = field(default_factory=set)
    is_clock: bool = False
    is_reset: bool = False
    is_fsm_state: bool = False
    is_secret: bool = False
    is_debug_sink: bool = False
    is_unpriv_input: bool = False
    is_lock_bit: bool = False
    is_lockable_csr: bool = False
    is_mmio_reg: bool = False
    comb_driven: bool = False
    reset_sync_clean: bool = False


@dataclass
class RtlFlowEdge:
    src: str
    dst: str
    module: str
    file: str
    line: int
    kind: str  # sequential | combinational | async_reset | instance_port
    clock: str = ""
    guarded_by_priv: bool = False
    guarded_by_lock: bool = False
    condition: str = ""


@dataclass
class RtlTriggerCone:
    control_signal: str
    target_signal: str
    module: str
    file: str
    line: int
    magic_literal: str = ""
    fan_in: int = 0
    condition: str = ""


@dataclass
class RtlModuleIR:
    name: str
    file: str
    line_start: int
    line_end: int
    language: str  # systemverilog | verilog | rtlil
    raw_header: str
    parameters: dict[str, str] = field(default_factory=dict)
    ports: list[dict[str, Any]] = field(default_factory=list)
    clocks: set[str] = field(default_factory=set)
    resets: set[str] = field(default_factory=set)
    async_resets: set[str] = field(default_factory=set)
    signals: dict[str, RtlSignal] = field(default_factory=dict)
    flows: list[RtlFlowEdge] = field(default_factory=list)
    fsm_registers: set[str] = field(default_factory=set)
    mmio_addresses: list[dict[str, Any]] = field(default_factory=list)
    sync_2ff_signals: set[str] = field(default_factory=set)
    sync_gray_signals: set[str] = field(default_factory=set)
    sync_async_fifo_signals: set[str] = field(default_factory=set)
    lock_enforced_csrs: set[str] = field(default_factory=set)
    trigger_cones: list[RtlTriggerCone] = field(default_factory=list)
    always_blocks: list[dict[str, Any]] = field(default_factory=list)
    state_writes: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class HwRtlDesignIR:
    modules: list[RtlModuleIR] = field(default_factory=list)
    files: list[str] = field(default_factory=list)


def _classify_signal(sig: RtlSignal) -> None:
    name = sig.name
    if _CLK_NAME_RE.search(name):
        sig.is_clock = True
    if _RST_NAME_RE.search(name):
        sig.is_reset = True
    if _FSM_NAME_RE.search(name):
        sig.is_fsm_state = True
    if _SECRET_NAME_RE.search(name):
        sig.is_secret = True
    if _DEBUG_SINK_RE.search(name) and sig.direction in ("output", "inout", "internal"):
        sig.is_debug_sink = True
    if _UNPRIV_INPUT_RE.search(name):
        sig.is_unpriv_input = True
    if _LOCK_NAME_RE.search(name):
        sig.is_lock_bit = True
    if _LOCKABLE_CSR_RE.search(name) and not sig.is_lock_bit:
        sig.is_lockable_csr = True


def _parse_rtlil_file(rel: str, text: str) -> list[RtlModuleIR]:
    """Parse Yosys RTLIL (``.il`` / ``.rtlil``) modules, wires, processes, cells, and connections."""
    modules: list[RtlModuleIR] = []
    lines = text.splitlines()
    cur: RtlModuleIR | None = None
    cur_clk = ""
    cur_cell_type = ""
    cur_cell_conns: dict[str, str] = {}
    cur_cell_line = 1

    def _clean_id(tok: str) -> str:
        return tok.lstrip("\\$").strip()

    def _flush_cell() -> None:
        nonlocal cur_cell_type, cur_cell_conns
        if cur is None or not cur_cell_type:
            return
        ctype = cur_cell_type.lower()
        clk = cur_cell_conns.get("CLK", "")
        arst = cur_cell_conns.get("ARST", "")
        if clk:
            cur.clocks.add(clk)
            if clk in cur.signals:
                cur.signals[clk].is_clock = True
        if arst:
            cur.resets.add(arst)
            cur.async_resets.add(arst)
            if arst in cur.signals:
                cur.signals[arst].is_reset = True
        out_sig = cur_cell_conns.get("Q") or cur_cell_conns.get("Y") or ""
        in_sigs = [
            v for k, v in cur_cell_conns.items()
            if k in ("D", "A", "B", "S", "EN") and v
        ]
        if out_sig and out_sig in cur.signals:
            if "dff" in ctype:
                if clk:
                    cur.signals[out_sig].clock_domains.add(clk)
                for src in in_sigs:
                    if src in cur.signals:
                        cur.flows.append(RtlFlowEdge(
                            src=src, dst=out_sig, module=cur.name, file=rel,
                            line=cur_cell_line, kind="sequential", clock=clk,
                        ))
            else:
                cur.signals[out_sig].comb_driven = True
                for src in in_sigs:
                    if src in cur.signals:
                        cur.flows.append(RtlFlowEdge(
                            src=src, dst=out_sig, module=cur.name, file=rel,
                            line=cur_cell_line, kind="combinational",
                        ))
        cur_cell_type = ""
        cur_cell_conns = {}

    for lineno, raw in enumerate(lines, start=1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("module "):
            mname = _clean_id(s.split()[1])
            cur = RtlModuleIR(
                name=mname, file=rel, line_start=lineno, line_end=lineno,
                language="rtlil", raw_header=s,
            )
            cur_clk = ""
            continue
        if cur is None:
            continue
        if s == "end":
            if cur_cell_type:
                _flush_cell()
            elif cur_clk:
                cur_clk = ""
            else:
                cur.line_end = lineno
                modules.append(cur)
                cur = None
            continue
        if s.startswith("wire "):
            parts = s.split()
            width = 1
            direction = "internal"
            wname = _clean_id(parts[-1])
            for idx, tok in enumerate(parts):
                if tok == "width" and idx + 1 < len(parts) and parts[idx + 1].isdigit():
                    width = int(parts[idx + 1])
                elif tok in ("input", "output", "inout"):
                    direction = tok
            sig = RtlSignal(
                name=wname, module=cur.name, file=rel, line=lineno,
                width=width, direction=direction, kind="wire",
            )
            _classify_signal(sig)
            cur.signals[wname] = sig
            if direction != "internal":
                cur.ports.append({"name": wname, "direction": direction, "width": width})
            if sig.is_clock:
                cur.clocks.add(wname)
            if sig.is_reset:
                cur.resets.add(wname)
        elif s.startswith("cell "):
            _flush_cell()
            parts = s.split()
            cur_cell_type = parts[1] if len(parts) > 1 else ""
            cur_cell_conns = {}
            cur_cell_line = lineno
        elif s.startswith("connect ") and cur_cell_type:
            parts = s.split()
            if len(parts) >= 3:
                cur_cell_conns[_clean_id(parts[1])] = _clean_id(parts[2])
        elif s.startswith("connect "):
            parts = s.split()
            if len(parts) >= 3:
                dst, src = _clean_id(parts[1]), _clean_id(parts[2])
                if dst in cur.signals and src in cur.signals:
                    cur.signals[dst].comb_driven = True
                    cur.flows.append(RtlFlowEdge(
                        src=src, dst=dst, module=cur.name, file=rel,
                        line=lineno, kind="combinational",
                    ))
        elif s.startswith("sync posedge ") or s.startswith("sync negedge "):
            parts = s.split()
            if len(parts) >= 3:
                net = _clean_id(parts[2])
                if _RST_NAME_RE.search(net):
                    cur.async_resets.add(net)
                    cur.resets.add(net)
                else:
                    cur_clk = net
                    cur.clocks.add(net)
        elif s.startswith("update "):
            parts = s.split()
            if len(parts) >= 3:
                dst, src = _clean_id(parts[1]), _clean_id(parts[2])
                if dst in cur.signals:
                    if cur_clk:
                        cur.signals[dst].clock_domains.add(cur_clk)
                    if src in cur.signals:
                        cur.flows.append(RtlFlowEdge(
                            src=src, dst=dst, module=cur.name, file=rel,
                            line=lineno, kind="sequential" if cur_clk else "combinational",
                            clock=cur_clk,
                        ))
    return modules


def _parse_sv_verilog_file(rel: str, raw_text: str) -> list[RtlModuleIR]:
    """Parse SystemVerilog / Verilog modules, signals, always blocks, CDC, resets, FSMs, MMIO."""
    text = _strip_sv_comments(raw_text)
    lang = "systemverilog" if rel.endswith((".sv", ".svh")) else "verilog"
    modules: list[RtlModuleIR] = []

    matches: list[tuple[int, int, str, str, str]] = []
    for m in _MODULE_RE.finditer(text):
        matches.append((m.start(), m.end(), m.group(1), m.group(2) or "", m.group(3) or ""))
    matched_starts = {x[0] for x in matches}
    for m in _MODULE_NO_PORTS_RE.finditer(text):
        if m.start() not in matched_starts:
            matches.append((m.start(), m.end(), m.group(1), "", ""))
    matches.sort(key=lambda x: x[0])

    for idx, (m_start, header_end, mname, param_str, port_str) in enumerate(matches):
        next_start = matches[idx + 1][0] if idx + 1 < len(matches) else len(text)
        end_m = _ENDMODULE_RE.search(text, header_end, next_start)
        m_end = end_m.end() if end_m else next_start
        body = text[header_end : (end_m.start() if end_m else next_start)]
        body_line_offset = text.count("\n", 0, header_end)
        line_start = text.count("\n", 0, m_start) + 1
        line_end = text.count("\n", 0, m_end) + 1
        raw_header = raw_text[m_start:header_end].strip()

        mod = RtlModuleIR(
            name=mname, file=rel, line_start=line_start, line_end=line_end,
            language=lang, raw_header=raw_header,
        )

        # 1. Parameters
        int_params: dict[str, int] = {}
        for pm in _PARAM_DECL_RE.finditer(param_str + "\n" + body):
            pname, pval = pm.group(2), pm.group(3).strip()
            mod.parameters[pname] = pval
            if pval.isdigit():
                int_params[pname] = int(pval)

        # 2. Ports from ANSI header + non-ANSI body declarations
        for port_src, base_off in ((port_str, text.count("\n", 0, m_start)), (body, body_line_offset)):
            for pm in _PORT_DECL_RE.finditer(port_src):
                direction = pm.group(1)
                width = _eval_width(pm.group(2), pm.group(3), int_params)
                sname = pm.group(4)
                if sname in _SV_KEYWORDS:
                    continue
                sline = base_off + port_src.count("\n", 0, pm.start()) + 1
                if sname not in mod.signals:
                    sig = RtlSignal(
                        name=sname, module=mname, file=rel, line=sline,
                        width=width, direction=direction, kind="port",
                    )
                    _classify_signal(sig)
                    mod.signals[sname] = sig
                    mod.ports.append({
                        "name": sname, "direction": direction, "width": width,
                    })
                else:
                    mod.signals[sname].direction = direction
                    mod.signals[sname].width = max(mod.signals[sname].width, width)

        # 3. Typedef enum FSM types
        enum_types: set[str] = set()
        for em in _ENUM_TYPEDEF_RE.finditer(body):
            enum_types.add(em.group(2))
        for etype in enum_types:
            for vm in re.finditer(rf"\b{re.escape(etype)}\s+([A-Za-z_][A-Za-z0-9_,\s]*);", body):
                v_line = body_line_offset + body.count("\n", 0, vm.start()) + 1
                for raw_var in vm.group(1).split(","):
                    vname = raw_var.strip()
                    if vname and vname not in _SV_KEYWORDS:
                        sig = mod.signals.get(vname) or RtlSignal(
                            name=vname, module=mname, file=rel, line=v_line,
                            width=4, direction="internal", kind="fsm_enum",
                        )
                        sig.is_fsm_state = True
                        _classify_signal(sig)
                        mod.signals[vname] = sig
                        mod.fsm_registers.add(vname)

        # 4. Internal signal declarations
        for sm in _SIGNAL_DECL_RE.finditer(body):
            skind = sm.group(1)
            width = _eval_width(sm.group(2), sm.group(3), int_params)
            sline = body_line_offset + body.count("\n", 0, sm.start()) + 1
            for raw_var in sm.group(4).split(","):
                sname = raw_var.strip()
                if not sname or sname in _SV_KEYWORDS:
                    continue
                if sname not in mod.signals:
                    sig = RtlSignal(
                        name=sname, module=mname, file=rel, line=sline,
                        width=width, direction="internal", kind=skind,
                    )
                    _classify_signal(sig)
                    mod.signals[sname] = sig
                else:
                    mod.signals[sname].width = max(mod.signals[sname].width, width)

        known = set(mod.signals.keys())

        # Detect Gray-code or async-FIFO module/signal hints
        for sname in known:
            if _GRAY_NAME_RE.search(sname):
                mod.sync_gray_signals.add(sname)
            if _FIFO_NAME_RE.search(sname):
                mod.sync_async_fifo_signals.add(sname)
            if mod.signals[sname].is_fsm_state:
                mod.fsm_registers.add(sname)

        # 5. Submodule instantiations (async_fifo / gray synchronizer / cdc_sync / reset_sync)
        for im in _INSTANCE_RE.finditer(body):
            mod_type, inst_name, conn_str = im.group(1), im.group(2), im.group(3)
            if mod_type in _SV_KEYWORDS or inst_name in _SV_KEYWORDS:
                continue
            conns = dict(_NAMED_CONN_RE.findall(conn_str))
            connected_sigs = [
                sig for expr in conns.values()
                for sig in _extract_identifiers(expr, known)
            ]
            low_type = f"{mod_type}_{inst_name}".lower()
            if _FIFO_NAME_RE.search(low_type):
                mod.sync_async_fifo_signals.update(connected_sigs)
            elif _GRAY_NAME_RE.search(low_type):
                mod.sync_gray_signals.update(connected_sigs)
            elif _SYNC_2FF_NAME_RE.search(low_type):
                mod.sync_2ff_signals.update(connected_sigs)
            if "reset_sync" in low_type or "rst_sync" in low_type:
                for cs in connected_sigs:
                    if cs in mod.signals and mod.signals[cs].is_reset:
                        mod.signals[cs].reset_sync_clean = True

        # 6. Continuous `assign` statements (combinational)
        for am in _ASSIGN_RE.finditer(body):
            dst = am.group(1)
            rhs = am.group(2)
            aline = body_line_offset + body.count("\n", 0, am.start()) + 1
            if dst not in mod.signals:
                continue
            mod.signals[dst].comb_driven = True
            rhs_sigs = _extract_identifiers(rhs, known)
            # Check for Gray encoding expression `x ^ (x >> 1)`
            if "^" in rhs and ">>" in rhs:
                mod.sync_gray_signals.add(dst)
                mod.sync_gray_signals.update(rhs_sigs)
            # Check for ternary / mux rare trigger or privilege guard
            has_priv = bool(_PRIV_GUARD_RE.search(rhs))
            is_magic, magic_lit = _is_rare_magic_literal(rhs)
            if is_magic:
                for ctrl in rhs_sigs:
                    if mod.signals[ctrl].is_unpriv_input or ctrl != dst:
                        mod.trigger_cones.append(RtlTriggerCone(
                            control_signal=ctrl, target_signal=dst, module=mname,
                            file=rel, line=aline, magic_literal=magic_lit,
                            fan_in=len(rhs_sigs), condition=rhs.strip()[:120],
                        ))
            for src in rhs_sigs:
                if src == dst:
                    continue
                mod.flows.append(RtlFlowEdge(
                    src=src, dst=dst, module=mname, file=rel, line=aline,
                    kind="combinational", guarded_by_priv=has_priv,
                ))

        # 7. Sequential `always_ff` / `always @(posedge ...)` blocks
        for bm in _ALWAYS_FF_RE.finditer(body):
            sens = bm.group(2)
            edges = _SENS_EDGE_RE.findall(sens)
            if not edges:
                continue
            clk = ""
            arst = ""
            for _edge_pol, net in edges:
                if _RST_NAME_RE.search(net):
                    arst = net
                elif not clk:
                    clk = net
                elif not arst:
                    arst = net
            if not clk:
                continue
            mod.clocks.add(clk)
            if clk in mod.signals:
                mod.signals[clk].is_clock = True
            if arst:
                mod.resets.add(arst)
                mod.async_resets.add(arst)
                if arst in mod.signals:
                    mod.signals[arst].is_reset = True

            b_end = _find_block_end(body, bm.end())
            block_text = body[bm.end() : b_end]
            b_line = body_line_offset + body.count("\n", 0, bm.start()) + 1
            mod.always_blocks.append({
                "kind": "always_ff",
                "clock": clk,
                "asyncReset": arst,
                "line": b_line,
            })

            # Track `if (...)` guards inside this sequential block
            if_conds = [m.group(1) for m in _IF_COND_RE.finditer(block_text)]
            block_has_priv = any(_PRIV_GUARD_RE.search(c) for c in if_conds)
            block_lock_conds = [c for c in if_conds if _LOCK_NAME_RE.search(c)]

            # Detect rare magic-value knock conditions inside the block
            magic_ctrls: list[tuple[str, str, str, int]] = []
            for cm in _IF_COND_RE.finditer(block_text):
                cond = cm.group(1)
                is_magic, magic_lit = _is_rare_magic_literal(cond)
                cond_sigs = _extract_identifiers(cond, known)
                if is_magic:
                    cline = b_line + block_text.count("\n", 0, cm.start())
                    for cs in cond_sigs:
                        magic_ctrls.append((cs, magic_lit, cond.strip()[:120], cline))
                elif len(cond_sigs) >= 5 and ("&&" in cond or "&" in cond):
                    # High fan-in combinational trigger cone
                    cline = b_line + block_text.count("\n", 0, cm.start())
                    for cs in cond_sigs:
                        if mod.signals[cs].is_unpriv_input:
                            magic_ctrls.append((cs, "high_fanin", cond.strip()[:120], cline))

            # Track MMIO decode case statements
            for casem in _CASE_RE.finditer(block_text):
                sel_expr = casem.group(1)
                if _MMIO_ADDR_RE.search(sel_expr):
                    mod.mmio_addresses.append({
                        "selector": sel_expr.strip(),
                        "line": b_line + block_text.count("\n", 0, casem.start()),
                    })

            # Track sequential assignments
            block_dsts: set[str] = set()
            for am in _STMT_ASSIGN_RE.finditer(block_text):
                dst, op, rhs = am.group(1), am.group(2), am.group(3)
                if dst not in mod.signals:
                    continue
                sline = b_line + block_text.count("\n", 0, am.start())
                sig = mod.signals[dst]
                sig.clock_domains.add(clk)
                block_dsts.add(dst)
                if sig.is_fsm_state or sig.is_lockable_csr or sig.is_secret:
                    mod.state_writes.append({
                        "dst": dst,
                        "clock": clk,
                        "line": sline,
                        "kind": (
                            "fsm_transition" if sig.is_fsm_state
                            else ("csr_write" if sig.is_lockable_csr else "secret_write")
                        ),
                    })

                # Reset synchronizer flop pattern: `rst_sync_ff <= {rst_sync_ff[0], 1'b1}`
                if sig.is_reset and op == "<=":
                    sig.reset_sync_clean = True

                # Check if destination CSR write is guarded by a lock bit
                if sig.is_lockable_csr and block_lock_conds:
                    # Check that the lock condition precedes or wraps this assignment
                    pre_ctx = block_text[: am.start()]
                    if any(lc in pre_ctx for lc in block_lock_conds):
                        mod.lock_enforced_csrs.add(dst)

                rhs_sigs = _extract_identifiers(rhs, known)
                # Detect 2-FF shift-register synchronizer pattern `{sync[0], src}` or `s1 <= src; s2 <= s1;`
                if "{" in rhs and dst in rhs_sigs:
                    for src in rhs_sigs:
                        if src != dst and mod.signals[src].width == 1:
                            mod.sync_2ff_signals.add(src)
                if "^" in rhs and ">>" in rhs:
                    mod.sync_gray_signals.add(dst)
                    mod.sync_gray_signals.update(rhs_sigs)

                # Propagate magic-value knock conditions to assigned targets (trigger cones)
                pre_ctx = block_text[: am.start()]
                for ctrl, mlit, cond_txt, _cline in magic_ctrls:
                    if cond_txt[:40] in pre_ctx:
                        mod.trigger_cones.append(RtlTriggerCone(
                            control_signal=ctrl, target_signal=dst, module=mname,
                            file=rel, line=sline, magic_literal=mlit,
                            fan_in=max(1, len(_extract_identifiers(cond_txt, known))),
                            condition=cond_txt,
                        ))

                for src in rhs_sigs:
                    if src == dst:
                        continue
                    mod.flows.append(RtlFlowEdge(
                        src=src, dst=dst, module=mname, file=rel, line=sline,
                        kind="sequential", clock=clk,
                        guarded_by_priv=block_has_priv,
                        guarded_by_lock=(dst in mod.lock_enforced_csrs),
                    ))

            # Detect 2-stage FF chain within same clock domain (`stage1 <= src; stage2 <= stage1;`)
            seq_edges_in_block = [
                e for e in mod.flows
                if e.module == mname and e.clock == clk and e.dst in block_dsts
            ]
            by_src: dict[str, list[RtlFlowEdge]] = {}
            for e in seq_edges_in_block:
                by_src.setdefault(e.src, []).append(e)
            for e1 in seq_edges_in_block:
                if e1.dst in by_src and mod.signals[e1.src].width == 1 and _SYNC_2FF_NAME_RE.search(e1.dst):
                    mod.sync_2ff_signals.add(e1.src)

        # 8. Combinational `always_comb` / `always @*` blocks
        for bm in _ALWAYS_COMB_RE.finditer(body):
            b_end = _find_block_end(body, bm.end())
            block_text = body[bm.end() : b_end]
            b_line = body_line_offset + body.count("\n", 0, bm.start()) + 1
            mod.always_blocks.append({"kind": "always_comb", "clock": "", "asyncReset": "", "line": b_line})

            if_conds = [m.group(1) for m in _IF_COND_RE.finditer(block_text)]
            block_has_priv = any(_PRIV_GUARD_RE.search(c) for c in if_conds)

            for casem in _CASE_RE.finditer(block_text):
                sel_expr = casem.group(1)
                if _MMIO_ADDR_RE.search(sel_expr):
                    mod.mmio_addresses.append({
                        "selector": sel_expr.strip(),
                        "line": b_line + block_text.count("\n", 0, casem.start()),
                    })

            magic_ctrls = []
            for cm in _IF_COND_RE.finditer(block_text):
                cond = cm.group(1)
                is_magic, magic_lit = _is_rare_magic_literal(cond)
                if is_magic:
                    cline = b_line + block_text.count("\n", 0, cm.start())
                    for cs in _extract_identifiers(cond, known):
                        magic_ctrls.append((cs, magic_lit, cond.strip()[:120], cline))

            for am in _STMT_ASSIGN_RE.finditer(block_text):
                dst, _op, rhs = am.group(1), am.group(2), am.group(3)
                if dst not in mod.signals:
                    continue
                sline = b_line + block_text.count("\n", 0, am.start())
                mod.signals[dst].comb_driven = True
                rhs_sigs = _extract_identifiers(rhs, known)
                if "^" in rhs and ">>" in rhs:
                    mod.sync_gray_signals.add(dst)
                    mod.sync_gray_signals.update(rhs_sigs)
                pre_ctx = block_text[: am.start()]
                for ctrl, mlit, cond_txt, _cline in magic_ctrls:
                    if cond_txt[:40] in pre_ctx:
                        mod.trigger_cones.append(RtlTriggerCone(
                            control_signal=ctrl, target_signal=dst, module=mname,
                            file=rel, line=sline, magic_literal=mlit,
                            fan_in=max(1, len(_extract_identifiers(cond_txt, known))),
                            condition=cond_txt,
                        ))
                for src in rhs_sigs:
                    if src == dst:
                        continue
                    mod.flows.append(RtlFlowEdge(
                        src=src, dst=dst, module=mname, file=rel, line=sline,
                        kind="combinational", guarded_by_priv=block_has_priv,
                    ))
                # Control-dependence mux edges from enclosing `if (ctrl)` guards (e.g. trojan_en_q gating status bus)
                for cm in _IF_COND_RE.finditer(pre_ctx):
                    for ctrl_sig in _extract_identifiers(cm.group(1), known):
                        if ctrl_sig != dst and not mod.signals[ctrl_sig].is_reset and not mod.signals[ctrl_sig].is_clock:
                            mod.flows.append(RtlFlowEdge(
                                src=ctrl_sig, dst=dst, module=mname, file=rel, line=sline,
                                kind="control_mux", guarded_by_priv=block_has_priv,
                            ))

        # 9. Infer clock domains for input ports feeding only a single sequential domain
        # (so input ports don't create false-positive CDCs, while cross-domain flops do)
        for sig in mod.signals.values():
            if sig.is_clock:
                mod.clocks.add(sig.name)
            if sig.is_reset:
                mod.resets.add(sig.name)

        modules.append(mod)
    return modules


def _iter_rtl_files(repo: Path, scope: Mapping[str, Any] | None = None) -> list[Path]:
    repo = Path(repo)
    if scope and isinstance(scope.get("inScope"), list) and scope["inScope"]:
        out: list[Path] = []
        for entry in scope["inScope"]:
            if not isinstance(entry, str):
                continue
            p = repo / entry
            if p.is_file() and p.suffix.lower() in RTL_EXTENSIONS:
                out.append(p)
        if out:
            return sorted(set(out))

    files: list[Path] = []
    for path in repo.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in RTL_EXTENSIONS:
            continue
        rel_parts = path.relative_to(repo).parts
        if any(part in _SKIP_DIRS for part in rel_parts[:-1]):
            continue
        files.append(path)
    return sorted(set(files))


def extract_hw_rtl_ir(
    repo_or_sources: Path | Mapping[str, str],
    scope: Mapping[str, Any] | None = None,
) -> HwRtlDesignIR:
    """Parse SystemVerilog / Verilog / RTLIL files into a structured :class:`HwRtlDesignIR`."""
    ir = HwRtlDesignIR()
    sources: list[tuple[str, str]] = []
    if isinstance(repo_or_sources, Mapping):
        for rel, content in sorted(repo_or_sources.items()):
            sources.append((str(rel), str(content)))
    else:
        repo = Path(repo_or_sources)
        for path in _iter_rtl_files(repo, scope):
            rel = path.relative_to(repo).as_posix()
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            sources.append((rel, text))

    for rel, text in sources:
        ir.files.append(rel)
        if rel.endswith((".il", ".rtlil")):
            ir.modules.extend(_parse_rtlil_file(rel, text))
        else:
            ir.modules.extend(_parse_sv_verilog_file(rel, text))
    return ir


def extract_hw_rtl_facts(
    repo_or_sources: Path | Mapping[str, str],
    scope: Mapping[str, Any] | None = None,
) -> FactBundle:
    """Lower RTL modules, blocks, signals, CDC/resets, FSMs, and MMIO trees into ``basanos.facts-v1``."""
    ir = extract_hw_rtl_ir(repo_or_sources, scope)
    bundle = FactBundle()
    seq = [0, 0, 0, 0, 0, 0]  # ep, df, sm, tb, authz, sink

    for mod in ir.modules:
        mod_sym = f"hw_rtl:{mod.file}:module:{mod.name}"
        bundle.add("symbols", {
            "symbol_id": mod_sym,
            "substrate": "hw_rtl",
            "name": mod.name,
            "qualified_name": f"{mod.file}::{mod.name}",
            "kind": "rtl_module",
            "file": mod.file,
            "line_start": mod.line_start,
            "line_end": mod.line_end,
            "signature": strip_control_chars(f"module {mod.name} ({len(mod.ports)} ports)"),
            "visibility": "public",
            "is_unsafe": False,
        })

        # Entrypoints for module interface / MMIO / JTAG / UART ports
        for port in mod.ports:
            pname = port["name"]
            sig = mod.signals[pname]
            sig_sym = f"hw_rtl:{mod.file}:sig:{mod.name}.{pname}"
            bundle.add("symbols", {
                "symbol_id": sig_sym,
                "substrate": "hw_rtl",
                "name": pname,
                "qualified_name": f"{mod.name}.{pname}",
                "kind": _signal_symbol_kind(sig),
                "file": mod.file,
                "line_start": sig.line,
                "line_end": sig.line,
                "signature": f"{sig.direction} [{sig.width - 1}:0] {pname}" if sig.width > 1 else f"{sig.direction} {pname}",
                "visibility": "public",
                "is_unsafe": sig.is_secret or sig.is_debug_sink,
            })
            if sig.direction == "input" and not sig.is_clock and not sig.is_reset:
                seq[0] += 1
                bundle.add("entrypoints", {
                    "entrypoint_id": f"hw_rtl:ep:{mod.file}:{seq[0]}",
                    "symbol_id": sig_sym,
                    "substrate": "hw_rtl",
                    "kind": "rtl_port",
                    "protocol": "mmio_or_bus",
                    "route_or_selector": f"{mod.name}.{pname}",
                    "file": mod.file,
                    "line": sig.line,
                    "visibility": "public",
                    "auth_required": False,
                })
            if sig.is_debug_sink:
                seq[5] += 1
                bundle.add("external_sinks", {
                    "sink_id": f"hw_rtl:sink:{mod.file}:{seq[5]}",
                    "symbol_id": sig_sym,
                    "sink_kind": "debug_or_mmio_bus",
                    "target": f"{mod.name}.{pname}",
                    "file": mod.file,
                    "line": sig.line,
                })

        # Internal signal symbols
        for sname, sig in sorted(mod.signals.items()):
            if sig.direction != "internal":
                continue
            sig_sym = f"hw_rtl:{mod.file}:sig:{mod.name}.{sname}"
            bundle.add("symbols", {
                "symbol_id": sig_sym,
                "substrate": "hw_rtl",
                "name": sname,
                "qualified_name": f"{mod.name}.{sname}",
                "kind": _signal_symbol_kind(sig),
                "file": mod.file,
                "line_start": sig.line,
                "line_end": sig.line,
                "signature": f"{sig.kind} [{sig.width - 1}:0] {sname}" if sig.width > 1 else f"{sig.kind} {sname}",
                "visibility": "internal",
                "is_unsafe": sig.is_secret,
            })
            if sig.is_debug_sink:
                seq[5] += 1
                bundle.add("external_sinks", {
                    "sink_id": f"hw_rtl:sink:{mod.file}:{seq[5]}",
                    "symbol_id": sig_sym,
                    "sink_kind": "debug_or_mmio_bus",
                    "target": f"{mod.name}.{sname}",
                    "file": mod.file,
                    "line": sig.line,
                })

        # Always blocks as symbols
        for b_idx, blk in enumerate(mod.always_blocks, start=1):
            blk_sym = f"hw_rtl:{mod.file}:blk:{mod.name}.{blk['kind']}_{b_idx}"
            bundle.add("symbols", {
                "symbol_id": blk_sym,
                "substrate": "hw_rtl",
                "name": f"{blk['kind']}_{b_idx}",
                "qualified_name": f"{mod.name}::{blk['kind']}_{b_idx}",
                "kind": blk["kind"],
                "file": mod.file,
                "line_start": int(blk["line"]),
                "line_end": int(blk["line"]),
                "signature": (
                    f"{blk['kind']} @(posedge {blk['clock']}"
                    + (f", negedge {blk['asyncReset']}" if blk["asyncReset"] else "")
                    + ")"
                    if blk["clock"]
                    else blk["kind"]
                ),
                "visibility": "internal",
                "is_unsafe": False,
            })

        # State mutations for all sequential FSM / CSR / secret writes (including enum/constant RHS)
        seen_sm: set[tuple[str, int, str]] = set()
        for sw in mod.state_writes:
            dst = str(sw["dst"])
            sline = int(sw["line"])
            mkind = str(sw["kind"])
            if (dst, sline, mkind) in seen_sm:
                continue
            seen_sm.add((dst, sline, mkind))
            seq[2] += 1
            bundle.add("state_mutations", {
                "mutation_id": f"hw_rtl:sm:{mod.file}:{seq[2]}",
                "symbol_id": f"hw_rtl:{mod.file}:sig:{mod.name}.{dst}",
                "target_resource": f"{mod.name}.{dst}",
                "slot_or_table": str(sw["clock"] or "comb"),
                "mutation_kind": mkind,
                "file": mod.file,
                "line": sline,
            })

        # Signal data-dependence edges + CDC trust boundaries + FSM/CSR state mutations
        for edge in mod.flows:
            src_sym = f"hw_rtl:{mod.file}:sig:{mod.name}.{edge.src}"
            dst_sym = f"hw_rtl:{mod.file}:sig:{mod.name}.{edge.dst}"
            src_sig = mod.signals[edge.src]
            dst_sig = mod.signals[edge.dst]
            seq[1] += 1
            taint_kind = f"{edge.kind}:{edge.clock}" if edge.clock else edge.kind
            if src_sig.is_secret:
                taint_kind = f"secret_flow:{taint_kind}"
            bundle.add("dataflow_edges", {
                "edge_id": f"hw_rtl:df:{mod.file}:{seq[1]}",
                "src_symbol_id": src_sym,
                "dst_symbol_id": dst_sym,
                "variable": edge.src,
                "file": mod.file,
                "line": edge.line,
                "taint_kind": taint_kind,
            })

            # FSM state register mutations & lockable CSR mutations (combinational/fallback)
            if dst_sig.is_fsm_state or dst_sig.is_lockable_csr or dst_sig.is_secret:
                mkind = (
                    "fsm_transition" if dst_sig.is_fsm_state
                    else ("csr_write" if dst_sig.is_lockable_csr else "secret_write")
                )
                if (edge.dst, edge.line, mkind) not in seen_sm:
                    seen_sm.add((edge.dst, edge.line, mkind))
                    seq[2] += 1
                    bundle.add("state_mutations", {
                        "mutation_id": f"hw_rtl:sm:{mod.file}:{seq[2]}",
                        "symbol_id": dst_sym,
                        "target_resource": f"{mod.name}.{edge.dst}",
                        "slot_or_table": edge.clock or "comb",
                        "mutation_kind": mkind,
                        "file": mod.file,
                        "line": edge.line,
                    })

            # Clock domain crossing trust boundaries
            if src_sig.clock_domains and dst_sig.clock_domains:
                for s_clk in sorted(src_sig.clock_domains):
                    for d_clk in sorted(dst_sig.clock_domains):
                        if s_clk != d_clk:
                            mech = (
                                "async_fifo" if edge.src in mod.sync_async_fifo_signals
                                else "gray_code" if edge.src in mod.sync_gray_signals
                                else "2ff_sync" if edge.src in mod.sync_2ff_signals
                                else "direct_unsync_cross"
                            )
                            seq[3] += 1
                            bundle.add("trust_boundaries", {
                                "boundary_id": f"hw_rtl:cdc:{mod.file}:{seq[3]}",
                                "symbol_id": dst_sym,
                                "src_zone": f"clk:{s_clk}",
                                "dst_zone": f"clk:{d_clk}",
                                "mechanism": mech,
                                "file": mod.file,
                                "line": edge.line,
                            })

            # Privilege / lock-bit authorization predicates
            if edge.guarded_by_priv or edge.guarded_by_lock:
                seq[4] += 1
                bundle.add("authz_predicates", {
                    "predicate_id": f"hw_rtl:auth:{mod.file}:{seq[4]}",
                    "symbol_id": dst_sym,
                    "predicate_kind": "rtl_lock_bit" if edge.guarded_by_lock else "rtl_privilege_ring",
                    "expression": f"{mod.name}.{edge.dst}",
                    "enforcer": "lock_bit" if edge.guarded_by_lock else "privilege_check",
                    "file": mod.file,
                    "line": edge.line,
                })

        # Async reset trust boundaries
        for rst in sorted(mod.async_resets):
            if rst in mod.signals:
                rsig = mod.signals[rst]
                rst_sym = f"hw_rtl:{mod.file}:sig:{mod.name}.{rst}"
                seq[3] += 1
                bundle.add("trust_boundaries", {
                    "boundary_id": f"hw_rtl:rst:{mod.file}:{seq[3]}",
                    "symbol_id": rst_sym,
                    "src_zone": "comb_logic" if rsig.comb_driven else "reset_pin",
                    "dst_zone": f"async_reset:{rst}",
                    "mechanism": "reset_sync" if rsig.reset_sync_clean else (
                        "combinational_glitch" if rsig.comb_driven else "direct_async_reset"
                    ),
                    "file": mod.file,
                    "line": rsig.line,
                })

    bundle.validate()
    return bundle


def _signal_symbol_kind(sig: RtlSignal) -> str:
    if sig.is_clock:
        return "rtl_clock"
    if sig.is_reset:
        return "rtl_reset"
    if sig.is_fsm_state:
        return "rtl_fsm_state"
    if sig.is_secret:
        return "rtl_secret_reg"
    if sig.is_lock_bit:
        return "rtl_lock_bit"
    if sig.is_lockable_csr:
        return "rtl_csr"
    return "rtl_signal"


def extract_hw_rtl_skeleton(
    repo_or_sources: Path | Mapping[str, str],
    scope: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Emit body-less ``skeleton.json`` (``rtl_hierarchy_and_ports``) wrapped in ``<untrusted_ip_rtl>``."""
    ir = extract_hw_rtl_ir(repo_or_sources, scope)
    files_out: list[dict[str, Any]] = []
    by_file: dict[str, list[RtlModuleIR]] = {}
    for mod in ir.modules:
        by_file.setdefault(mod.file, []).append(mod)

    for rel, mods in sorted(by_file.items()):
        mod_entries: list[dict[str, Any]] = []
        decls: list[str] = []
        for mod in mods:
            port_summary = ", ".join(
                f"{p['direction']} [{p['width'] - 1}:0] {p['name']}" if p["width"] > 1 else f"{p['direction']} {p['name']}"
                for p in mod.ports
            )
            sig_line = f"module {mod.name} ({port_summary});"
            decls.append(sig_line)
            mod_entries.append({
                "module": strip_control_chars(mod.name),
                "language": mod.language,
                "parameters": {strip_control_chars(k): strip_control_chars(v) for k, v in sorted(mod.parameters.items())},
                "ports": [
                    {
                        "name": strip_control_chars(p["name"]),
                        "direction": p["direction"],
                        "width": int(p["width"]),
                    }
                    for p in mod.ports
                ],
                "clocks": sorted(mod.clocks),
                "resets": sorted(mod.resets),
                "asyncResets": sorted(mod.async_resets),
                "fsmRegisters": sorted(mod.fsm_registers),
                "mmioDecodeCount": len(mod.mmio_addresses),
                "envelope": wrap_untrusted_ip_rtl(mod.raw_header, source=f"{rel}:{mod.name}"),
            })
        files_out.append({
            "path": rel,
            "language": mods[0].language if mods else "systemverilog",
            "functions": len(mods),
            "modules": mod_entries,
            "declarations": decls,
            "envelope": wrap_untrusted_ip_rtl("\n".join(decls), source=rel),
        })

    return {
        "schema": "basanos.hw_rtl.skeleton/v1",
        "substrate": "hw_rtl",
        "envelopeTag": "untrusted_ip_rtl",
        "files": files_out,
        "totalFiles": len(files_out),
        "totalModules": len(ir.modules),
    }


__all__ = [
    "RTL_EXTENSIONS",
    "HwRtlDesignIR",
    "RtlFlowEdge",
    "RtlModuleIR",
    "RtlSignal",
    "RtlTriggerCone",
    "extract_hw_rtl_facts",
    "extract_hw_rtl_ir",
    "extract_hw_rtl_skeleton",
]
