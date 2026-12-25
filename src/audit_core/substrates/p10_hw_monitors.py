"""Synthesizable SVA-to-RTL Assertion Monitor Compiler & LUT-Budgeted Placement (ADR-0018 / MORPHE-114).

Compiles SystemVerilog Assertions (SVA) security properties into synthesizable
SystemVerilog RTL assertion monitor modules (``always_ff`` sequential checkers
with sticky ``alert_o`` / ``alert_count_o`` outputs and zero non-synthesizable
constructs), estimates or uses measured LUT/FF hardware costs, verifies every
monitor via :func:`monitor_dryrun_replay` (strict ``tp == 100%`` and ``fp == 0``),
and runs exact deterministic LUT/area-budgeted ``monitor-placement``.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from audit_core import phase_closure as pc
from audit_core.agent_tools.monitor_dryrun import monitor_dryrun_replay
from audit_core.artifact_io import atomic_write_text
from audit_core.substrates.p10_monitoring import (
    UNVERIFIED_MONITOR_REJECTED,
    UnverifiedMonitorError,
)

HW_MONITOR_SCHEMA = "basanos.p10-hw-monitors/v1"
HW_PLACEMENT_SCHEMA = "basanos.p10-hw-monitor-placement/v1"

_IDENT_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\b")
_SVA_KEYWORDS = frozenset({
    "assert", "property", "disable", "iff", "posedge", "negedge", "rose",
    "fell", "changed", "past", "stable", "onehot", "onehot0", "isunknown",
})
_DELAY_FIXED_RE = re.compile(r"##(\d+)\b")
_DELAY_RANGE_RE = re.compile(r"##\[\s*(\d+)\s*:\s*(\d+)\s*\]")
_PAST_RE = re.compile(r"\$past\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)")
_ROSE_RE = re.compile(r"\$rose\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)")
_FELL_RE = re.compile(r"\$fell\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)")
_CHANGED_RE = re.compile(r"\$changed\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)")
_STABLE_RE = re.compile(r"\$stable\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)")
_DISABLE_IFF_RE = re.compile(r"disable\s+iff\s*\(([^)]+)\)", re.IGNORECASE)
_CLOCK_EVENT_RE = re.compile(r"@\s*\(\s*(posedge|negedge)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\)")
_NON_SYNTH_RE = re.compile(r"\$(?:display|finish|stop|fatal|monitor|strobe)\b|\binitial\b|#\d+")

_EXACT_LIMIT = 22


def _sanitize_mod_name(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", raw.strip().lower()).strip("_")
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"mon_{cleaned}"
    return cleaned if cleaned.endswith("_mon") else f"{cleaned}_mon"


def _strip_sva_wrapper(prop: str) -> tuple[str, str, str]:
    """Extract ``(clock_signal, disable_expr, core_property_expr)`` from an SVA string."""
    text = prop.strip()
    clk = ""
    dis = ""
    # Strip outer `assert property (...) ;`
    m = re.match(r"^(?:assert\s+)?property\s*\((.*)\)\s*;?\s*$", text, re.DOTALL | re.IGNORECASE)
    if m:
        text = m.group(1).strip()
    cm = _CLOCK_EVENT_RE.search(text)
    if cm:
        clk = cm.group(2)
        text = (text[: cm.start()] + " " + text[cm.end() :]).strip()
    dm = _DISABLE_IFF_RE.search(text)
    if dm:
        dis = dm.group(1).strip()
        text = (text[: dm.start()] + " " + text[dm.end() :]).strip()
    return clk, dis, text.rstrip(";").strip()


def _lower_sva_expr_to_rtl(expr: str) -> tuple[str, set[str]]:
    """Replace ``$past/$rose/$fell/$changed/$stable`` with synthesizable registered signals."""
    prev_needed: set[str] = set()

    def _sub_past(m: re.Match[str]) -> str:
        s = m.group(1)
        prev_needed.add(s)
        return f"{s}_q"

    def _sub_rose(m: re.Match[str]) -> str:
        s = m.group(1)
        prev_needed.add(s)
        return f"({s} && !{s}_q)"

    def _sub_fell(m: re.Match[str]) -> str:
        s = m.group(1)
        prev_needed.add(s)
        return f"(!{s} && {s}_q)"

    def _sub_changed(m: re.Match[str]) -> str:
        s = m.group(1)
        prev_needed.add(s)
        return f"({s} != {s}_q)"

    def _sub_stable(m: re.Match[str]) -> str:
        s = m.group(1)
        prev_needed.add(s)
        return f"({s} == {s}_q)"

    out = _PAST_RE.sub(_sub_past, expr)
    out = _ROSE_RE.sub(_sub_rose, out)
    out = _FELL_RE.sub(_sub_fell, out)
    out = _CHANGED_RE.sub(_sub_changed, out)
    out = _STABLE_RE.sub(_sub_stable, out)
    return out.strip(), prev_needed


def _estimate_lut_ff_cost(
    core_expr: str,
    *,
    prev_signals: set[str],
    delay_cycles: int,
    signal_widths: Mapping[str, int],
) -> tuple[int, int]:
    """Deterministic FPGA LUT6 & FF area cost estimator for a synthesized SVA monitor."""
    # Base alert_o + 8-bit saturating alert_count_o
    ffs = 1 + 8
    luts = 4
    # Previous-cycle state registers for $past/$rose/$fell/$changed/$stable
    for s in prev_signals:
        w = max(1, int(signal_widths.get(s, 1)))
        ffs += w
        luts += max(1, (w + 3) // 4)
    # Shift-register or countdown timer for `|=>` / `##N` / `##[M:N]`
    if delay_cycles > 0:
        ffs += delay_cycles
        luts += max(2, delay_cycles * 2)
    # Logic operators and comparators
    comp_ops = len(re.findall(r"==|!=|<=|>=|<|>", core_expr))
    bool_ops = len(re.findall(r"&&|\|\||!|\^|&|\|", core_expr))
    luts += comp_ops * 4 + max(1, bool_ops)
    return luts, ffs


def compile_sva_to_rtl_monitor(spec: Mapping[str, Any]) -> dict[str, Any]:
    """Compile one SVA security property spec into a synthesizable SystemVerilog RTL monitor.

    Produces:
    - Pure synthesizable SystemVerilog module (``systemverilog`` field) using
      ``always_ff`` + sticky ``alert_o`` / ``alert_count_o`` (zero ``$display`` /
      ``initial`` / ``#delay``).
    - Estimated or measured LUT and FF costs (``lutCost``, ``ffCost``,
      ``costMeasured``, ``costBasis``).
    - Declarative ``matcher`` compatible with :func:`monitor_dryrun_replay`.
    """
    mid = str(spec.get("id") or spec.get("name") or "hw-sva-monitor")
    mod_name = _sanitize_mod_name(str(spec.get("moduleName") or mid))
    sva_prop = str(spec.get("svaProperty") or spec.get("property") or "").strip()
    if not sva_prop:
        raise ValueError(f"SVA monitor {mid!r} requires a non-empty 'svaProperty'")

    parsed_clk, parsed_dis, core = _strip_sva_wrapper(sva_prop)
    clk = str(spec.get("clock") or parsed_clk or "clk")
    rst = str(spec.get("reset") or "rst_n")
    rst_active_low = bool(spec.get("resetActiveLow", rst.endswith("_n") or parsed_dis.startswith("!")))

    # Split implication operator `|->` (overlapping) or `|=>` (next-cycle non-overlapping)
    antecedent = ""
    consequent = core
    implication_op = ""
    if "|=>" in core:
        antecedent, consequent = (p.strip() for p in core.split("|=>", 1))
        implication_op = "|=>"
    elif "|->" in core:
        antecedent, consequent = (p.strip() for p in core.split("|->", 1))
        implication_op = "|->"

    # Extract temporal delay `##N` or `##[min:max]` on consequent
    delay_min = 0
    delay_max = 0
    rm = _DELAY_RANGE_RE.search(consequent)
    if rm:
        delay_min = int(rm.group(1))
        delay_max = int(rm.group(2))
        consequent = _DELAY_RANGE_RE.sub("", consequent, count=1).strip()
    else:
        fm = _DELAY_FIXED_RE.search(consequent)
        if fm:
            delay_min = int(fm.group(1))
            delay_max = delay_min
            consequent = _DELAY_FIXED_RE.sub("", consequent, count=1).strip()
    if implication_op == "|=>":
        delay_min += 1
        delay_max += 1

    ant_rtl, prev_ant = _lower_sva_expr_to_rtl(antecedent) if antecedent else ("", set())
    con_rtl, prev_con = _lower_sva_expr_to_rtl(consequent)
    prev_signals = prev_ant | prev_con

    # Collect signal ports
    explicit_widths = {
        str(k): int(v) for k, v in (spec.get("signalWidths") or {}).items()
        if isinstance(v, int) and not isinstance(v, bool)
    }
    raw_idents = _IDENT_RE.findall(re.sub(r"\d+'[hHbBdDoO][0-9a-fA-F_]+", " ", core))
    observed_signals: list[str] = []
    for ident in raw_idents:
        if ident in _SVA_KEYWORDS or ident in (clk, rst):
            continue
        if ident not in observed_signals:
            observed_signals.append(ident)
    for sig in explicit_widths:
        if sig not in observed_signals and sig not in (clk, rst):
            observed_signals.append(sig)

    # Build synthesizable SystemVerilog module
    rst_cond = f"!{rst}" if rst_active_low else rst
    rst_edge = f"negedge {rst}" if rst_active_low else f"posedge {rst}"

    port_lines = [
        f"    input  logic       {clk},",
        f"    input  logic       {rst},",
    ]
    for sig in observed_signals:
        w = explicit_widths.get(sig, 1)
        w_decl = f"[{w - 1}:0]" if w > 1 else "     "
        port_lines.append(f"    input  logic {w_decl} {sig},")
    port_lines.append("    output logic       alert_o,")
    port_lines.append("    output logic [7:0] alert_count_o")

    decl_lines: list[str] = []
    reset_lines: list[str] = ["            alert_o       <= 1'b0;", "            alert_count_o <= 8'd0;"]
    body_lines: list[str] = []

    for sig in sorted(prev_signals):
        w = explicit_widths.get(sig, 1)
        w_decl = f"[{w - 1}:0] " if w > 1 else ""
        decl_lines.append(f"    logic {w_decl}{sig}_q;")
        reset_lines.append(f"            {sig}_q <= '0;")
        body_lines.append(f"            {sig}_q <= {sig};")

    if delay_max > 0:
        if delay_min == delay_max:
            # Fixed N-cycle pipeline shift register
            decl_lines.append(f"    logic [{delay_max - 1}:0] ant_pipe_q;")
            reset_lines.append("            ant_pipe_q <= '0;")
            if delay_max == 1:
                body_lines.append(f"            ant_pipe_q[0] <= ({ant_rtl or '1\'b1'});")
                trigger_expr = "ant_pipe_q[0]"
            else:
                body_lines.append(
                    f"            ant_pipe_q <= {{ant_pipe_q[{delay_max - 2}:0], ({ant_rtl or '1\'b1'})}};"
                )
                trigger_expr = f"ant_pipe_q[{delay_max - 1}]"
            violation_expr = f"({trigger_expr}) && !({con_rtl})"
        else:
            # Bounded window [delay_min : delay_max] watchdog counter
            decl_lines.append("    logic       armed_q;")
            decl_lines.append("    logic [7:0] win_cnt_q;")
            reset_lines.append("            armed_q   <= 1'b0;")
            reset_lines.append("            win_cnt_q <= 8'd0;")
            body_lines.extend([
                f"            if ({ant_rtl or '1\'b1'}) begin",
                "                armed_q   <= 1'b1;",
                "                win_cnt_q <= 8'd0;",
                "            end else if (armed_q) begin",
                f"                if (({con_rtl}) && win_cnt_q >= 8'd{delay_min}) begin",
                "                    armed_q   <= 1'b0;",
                "                    win_cnt_q <= 8'd0;",
                f"                end else if (win_cnt_q >= 8'd{delay_max}) begin",
                "                    armed_q   <= 1'b0;",
                "                    win_cnt_q <= 8'd0;",
                "                end else begin",
                "                    win_cnt_q <= win_cnt_q + 8'd1;",
                "                end",
                "            end",
            ])
            violation_expr = f"(armed_q && (win_cnt_q >= 8'd{delay_max}) && !({con_rtl}))"
    else:
        violation_expr = f"(({ant_rtl}) && !({con_rtl}))" if ant_rtl else f"!({con_rtl})"

    sv_lines = [
        f"// Synthesizable Basanos p10 Hardware Assertion Monitor: {mid}",
        f"// Source SVA: {sva_prop}",
        f"module {mod_name} (",
        *port_lines,
        ");",
        *decl_lines,
        "    logic violation_w;",
        f"    assign violation_w = {violation_expr};",
        "",
        f"    always_ff @(posedge {clk} or {rst_edge}) begin",
        f"        if ({rst_cond}) begin",
        *reset_lines,
        "        end else begin",
        *body_lines,
        "            if (violation_w) begin",
        "                alert_o <= 1'b1;",
        "                if (alert_count_o != 8'hFF)",
        "                    alert_count_o <= alert_count_o + 8'd1;",
        "            end",
        "        end",
        "    end",
        "endmodule",
        "",
    ]
    sv_code = "\n".join(sv_lines)
    is_synthesizable = not bool(_NON_SYNTH_RE.search(sv_code))

    est_lut, est_ff = _estimate_lut_ff_cost(
        core,
        prev_signals=prev_signals,
        delay_cycles=delay_max,
        signal_widths=explicit_widths,
    )
    measured_lut = spec.get("measuredLutCost", spec.get("measuredCost"))
    if measured_lut is not None and not isinstance(measured_lut, bool):
        lut_cost = max(1, int(round(float(measured_lut))))
        cost_measured = True
        cost_basis = "measured:lut6"
    else:
        lut_cost = int(spec.get("lutCost") or est_lut)
        cost_measured = False
        cost_basis = "estimated:sva_lut_model"

    ff_cost = int(spec.get("ffCost") or est_ff)

    # Declarative matcher for monitor_dryrun_replay
    raw_matcher = spec.get("matcher")
    if isinstance(raw_matcher, Mapping):
        matcher = dict(raw_matcher)
    else:
        predicates = list(spec.get("predicates") or spec.get("signalPredicates") or ())
        matcher = {
            "kind": "hw_sva",
            "predicates": predicates,
        }
        if spec.get("event"):
            matcher["event"] = str(spec["event"])

    return {
        "id": mid,
        "name": str(spec.get("name") or mid),
        "moduleName": mod_name,
        "substrate": "hw_rtl",
        "backend": "sva_rtl_monitor",
        "monitorType": "hw_sva_rtl",
        "severity": str(spec.get("severity") or "CRITICAL"),
        "covers": list(spec.get("covers") or ()),
        "svaProperty": sva_prop,
        "synthesizable": is_synthesizable,
        "lutCost": lut_cost,
        "ffCost": ff_cost,
        "measuredCost": lut_cost if cost_measured else None,
        "measuredCostUnit": "lut6" if cost_measured else "",
        "costMeasured": cost_measured,
        "costBasis": cost_basis,
        "artifact": {
            "moduleName": mod_name,
            "clock": clk,
            "reset": rst,
            "resetActiveLow": rst_active_low,
            "ports": observed_signals,
            "delayCycles": delay_max,
            "lutCost": lut_cost,
            "ffCost": ff_cost,
            "synthesizable": is_synthesizable,
            "systemverilog": sv_code,
        },
        "matcher": matcher,
    }


def compile_hw_monitors(
    specs: Sequence[Mapping[str, Any]],
    *,
    output_dir: Path | None = None,
    record_ledger: bool = True,
) -> dict[str, Any]:
    """Compile a batch of SVA specs into synthesizable SystemVerilog RTL monitors."""
    compiled = [compile_sva_to_rtl_monitor(s) for s in specs]
    payload: dict[str, Any] = {
        "schema": HW_MONITOR_SCHEMA,
        "generatedAt": datetime.now(UTC).isoformat(timespec="seconds"),
        "substrate": "hw_rtl",
        "count": len(compiled),
        "totalLutCost": sum(int(m["lutCost"]) for m in compiled),
        "totalFfCost": sum(int(m["ffCost"]) for m in compiled),
        "allSynthesizable": all(bool(m["synthesizable"]) for m in compiled),
        "monitors": compiled,
    }
    if output_dir is not None:
        p10_dir = Path(output_dir) / "p10_monitoring"
        p10_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            p10_dir / "hw-rtl-monitors.json",
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
        )
        rtl_dir = p10_dir / "rtl_monitors"
        rtl_dir.mkdir(parents=True, exist_ok=True)
        for mon in compiled:
            atomic_write_text(
                rtl_dir / f"{mon['moduleName']}.sv",
                str(mon["artifact"]["systemverilog"]),
            )
        if record_ledger:
            pc.record_run(Path(output_dir), "monitor_compile", via="p10_hw_monitors")
    return payload


def _exact_lut_ff_max_coverage(
    flows: frozenset[str],
    candidates: Sequence[tuple[str, frozenset[str], int, int]],
    lut_budget: int,
    ff_budget: int | None,
) -> tuple[tuple[str, ...], int, int, frozenset[str]]:
    """Exact deterministic LUT (and optional FF) budgeted maximum-coverage optimizer."""
    affordable = [
        c for c in candidates
        if c[2] <= lut_budget and (ff_budget is None or c[3] <= ff_budget) and (c[1] & flows)
    ]
    if not affordable or not flows:
        return (), 0, 0, frozenset()

    if len(affordable) > _EXACT_LIMIT:
        remaining = set(flows)
        lut_spent = 0
        ff_spent = 0
        chosen: list[str] = []
        while remaining:
            best: tuple[str, frozenset[str], int, int] | None = None
            best_score = (-1.0, "")
            for cand in affordable:
                mid, cov, lcost, fcost = cand
                if mid in chosen or lut_spent + lcost > lut_budget:
                    continue
                if ff_budget is not None and ff_spent + fcost > ff_budget:
                    continue
                gain = len(cov & remaining)
                if gain == 0:
                    continue
                ratio = gain / max(lcost, 1)
                if ratio > best_score[0] or (ratio == best_score[0] and (not best or mid < best[0])):
                    best = cand
                    best_score = (ratio, mid)
            if best is None:
                break
            chosen.append(best[0])
            lut_spent += best[2]
            ff_spent += best[3]
            remaining -= best[1]
        return tuple(sorted(chosen)), lut_spent, ff_spent, frozenset(flows - remaining)

    ordered = sorted(
        affordable,
        key=lambda c: (-(len(c[1] & flows) / max(c[2], 1)), -len(c[1] & flows), c[2], c[3], c[0]),
    )
    n = len(ordered)
    suffix_union: list[frozenset[str]] = [frozenset()] * (n + 1)
    for i in range(n - 1, -1, -1):
        suffix_union[i] = suffix_union[i + 1] | (ordered[i][1] & flows)

    best_key: tuple[int, int, int, tuple[str, ...]] = (0, 0, 0, ())
    best_cov: frozenset[str] = frozenset()

    def _search(idx: int, l_spent: int, f_spent: int, cov: frozenset[str], picked: list[str]) -> None:
        nonlocal best_key, best_cov
        cur_n = len(cov)
        cur_ids = tuple(sorted(picked))
        if (
            cur_n > best_key[0]
            or (cur_n == best_key[0] and l_spent < best_key[1])
            or (cur_n == best_key[0] and l_spent == best_key[1] and f_spent < best_key[2])
            or (
                cur_n == best_key[0]
                and l_spent == best_key[1]
                and f_spent == best_key[2]
                and (not best_key[3] or cur_ids < best_key[3])
            )
        ):
            best_key = (cur_n, l_spent, f_spent, cur_ids)
            best_cov = cov

        if idx >= n:
            return
        max_possible = len(cov | suffix_union[idx])
        if max_possible < best_key[0]:
            return
        if max_possible == best_key[0] and l_spent >= best_key[1]:
            return

        mid, mcov, lcost, fcost = ordered[idx]
        if l_spent + lcost <= lut_budget and (ff_budget is None or f_spent + fcost <= ff_budget):
            new_cov = cov | (mcov & flows)
            if len(new_cov) > len(cov):
                _search(idx + 1, l_spent + lcost, f_spent + fcost, new_cov, [*picked, mid])
        _search(idx + 1, l_spent, f_spent, cov, picked)

    _search(0, 0, 0, frozenset(), [])
    return best_key[3], best_key[1], best_key[2], best_cov


def place_hw_monitors(
    monitors: Sequence[Mapping[str, Any]],
    *,
    flows: Sequence[str],
    dryrun_report: Mapping[str, Any] | None,
    lut_budget: int,
    ff_budget: int | None = None,
    strict: bool = True,
    output_dir: Path | None = None,
    record_ledger: bool = True,
) -> dict[str, Any]:
    """Place dry-run-verified SVA RTL monitors under an explicit LUT (and optional FF) area budget.

    Enforces ``monitor_dryrun_replay`` ``tp == 100%`` and ``fp == 0`` fail-closed
    (:class:`UnverifiedMonitorError`) before optimization.
    """
    if not isinstance(dryrun_report, Mapping) or not isinstance(dryrun_report.get("results"), list):
        raise UnverifiedMonitorError(
            f"{UNVERIFIED_MONITOR_REJECTED}: monitor_dryrun_replay must verify all hw_rtl monitors "
            "(tp == 100%, fp == 0) before LUT-budgeted monitor-placement"
        )

    dry_by_id: dict[str, Mapping[str, Any]] = {
        str(r.get("monitorId") or ""): r
        for r in dryrun_report["results"]
        if isinstance(r, Mapping) and r.get("monitorId")
    }

    verified: list[Mapping[str, Any]] = []
    rejected_unverified: list[dict[str, Any]] = []
    for mon in monitors:
        mid = str(mon.get("id") or mon.get("name") or "")
        dr = dry_by_id.get(mid)
        if dr is None:
            rejected_unverified.append({"monitorId": mid, "reason": "missing_dryrun_receipt"})
            continue
        tp_rate = float(dr.get("tpRate", 0.0))
        fp_cnt = int(dr.get("fp", 0))
        if not (bool(dr.get("verified")) and tp_rate == 1.0 and fp_cnt == 0):
            rejected_unverified.append({
                "monitorId": mid,
                "tpRate": tp_rate,
                "fp": fp_cnt,
                "reason": "; ".join(dr.get("rejectionReasons") or ()) or "failed_dryrun_gate",
            })
            continue
        if not bool(mon.get("synthesizable", True)):
            rejected_unverified.append({"monitorId": mid, "reason": "non_synthesizable_rtl"})
            continue
        verified.append(mon)

    if strict and rejected_unverified:
        bad_ids = [r["monitorId"] for r in rejected_unverified]
        details = "; ".join(f"{r['monitorId']}: {r['reason']}" for r in rejected_unverified)
        raise UnverifiedMonitorError(
            f"{UNVERIFIED_MONITOR_REJECTED}: {len(bad_ids)} hw_rtl monitor(s) rejected before placement: {details}",
            rejected_ids=bad_ids,
        )

    flow_set = frozenset(str(f) for f in flows if str(f).strip())
    rows_by_id: dict[str, dict[str, Any]] = {}
    solver_specs: list[tuple[str, frozenset[str], int, int]] = []
    for mon in verified:
        mid = str(mon.get("id") or mon.get("name") or "")
        lcost = max(1, int(mon.get("lutCost") or 1))
        fcost = max(1, int(mon.get("ffCost") or 1))
        covers = sorted(f for f in (str(x) for x in (mon.get("covers") or ())) if f in flow_set)
        dr = dry_by_id[mid]
        rows_by_id[mid] = {
            "id": mid,
            "moduleName": str(mon.get("moduleName") or ""),
            "substrate": "hw_rtl",
            "lutCost": lcost,
            "ffCost": fcost,
            "costMeasured": bool(mon.get("costMeasured", False)),
            "costBasis": str(mon.get("costBasis") or "estimated:sva_lut_model"),
            "covers": covers,
            "dryrunVerified": True,
            "tpRate": float(dr.get("tpRate", 1.0)),
            "fp": int(dr.get("fp", 0)),
        }
        solver_specs.append((mid, frozenset(covers), lcost, fcost))

    chosen_ids, lut_spent, ff_spent, covered = _exact_lut_ff_max_coverage(
        flow_set, solver_specs, int(lut_budget), ff_budget
    )
    chosen_set = set(chosen_ids)
    uncovered = sorted(flow_set - covered)

    payload: dict[str, Any] = {
        "schema": HW_PLACEMENT_SCHEMA,
        "generatedAt": datetime.now(UTC).isoformat(timespec="seconds"),
        "status": "ok",
        "substrate": "hw_rtl",
        "solver": "exact_lut_budgeted" if len(solver_specs) <= _EXACT_LIMIT else "greedy_lut_budgeted",
        "lutBudget": int(lut_budget),
        "lutSpent": lut_spent,
        "lutUtilization": round(lut_spent / max(int(lut_budget), 1), 4),
        "ffBudget": ff_budget,
        "ffSpent": ff_spent,
        "withinBudget": lut_spent <= int(lut_budget) and (ff_budget is None or ff_spent <= ff_budget),
        "fullCoverage": not uncovered,
        "flows": sorted(flow_set),
        "covered": sorted(covered),
        "uncovered": uncovered,
        "chosen": [rows_by_id[mid] for mid in chosen_ids],
        "rejectedByBudget": [rows_by_id[mid] for mid in sorted(rows_by_id) if mid not in chosen_set],
        "rejectedUnverified": rejected_unverified,
    }

    if output_dir is not None:
        p10_dir = Path(output_dir) / "p10_monitoring"
        p10_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            p10_dir / "hw-monitor-placement.json",
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
        )
        if record_ledger:
            pc.record_run(Path(output_dir), "monitor_placement", via="p10_hw_monitors")
    return payload


__all__ = [
    "HW_MONITOR_SCHEMA",
    "HW_PLACEMENT_SCHEMA",
    "compile_hw_monitors",
    "compile_sva_to_rtl_monitor",
    "monitor_dryrun_replay",
    "place_hw_monitors",
]
