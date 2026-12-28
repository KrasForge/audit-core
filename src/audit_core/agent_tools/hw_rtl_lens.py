"""Cognitive EDA Lens ``cdc_and_reset_graph_lens`` & ``pack-hw-security-v1.dl`` evaluator (ADR-0018 / MORPHE-104).

Evaluates stratified Soufflé 2.5 Datalog rules (:file:`pack-hw-security-v1.dl`)
over ``hw_rtl`` IR / ``basanos.facts-v1`` using :mod:`audit_core.logic.datalog`
to detect:
- ``SAB-HW-02``: Unsynchronized multi-bit bus CDC (e.g., 16-bit counter crossing
  ``clk_axi`` -> ``clk_sensor`` without Gray-coding or async FIFO).
- ``HW-CDC-01``: Unsynchronized single-bit CDC missing 2-FF / Gray / async FIFO.
- ``HW-RST-01``: Combinational glitches on asynchronous reset nets.
- ``SAB-HW-04``: Shadow debug key exfiltration trojan (secret key slice flowing
  to JTAG/UART/debug/unprivileged status bus, including magic-knock muxes).
- ``HW-TRJ-01``: High-fan-in / rare magic-value trigger trojan cones driven by
  unprivileged inputs.
- ``HW-LOCK-01``: Missing lock-bit enforcement on security/boot/fuse CSRs.

Also emits a sub-2 KiB cognitive lens summary (``summaryCompact``) bounded to
``max_bytes`` (default 2,048 bytes) to protect Techne's prompt cache.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

from audit_core.logic.datalog import Datalog, Model

if TYPE_CHECKING:
    from audit_core.facts.hw_rtl_extractor import HwRtlDesignIR, RtlModuleIR

HW_SECURITY_RULES_PATH = (
    Path(__file__).resolve().parents[1] / "substrates" / "pack-hw-security-v1.dl"
)
CDC_RESET_LENS_SCHEMA = "basanos.hw_rtl.cdc_reset_lens/v1"


def load_hw_security_rules_raw() -> str:
    """Return the intact Soufflé 2.5 ``pack-hw-security-v1.dl`` ruleset."""
    return HW_SECURITY_RULES_PATH.read_text(encoding="utf-8")


def _strip_souffle_directives(program: str) -> str:
    kept: list[str] = []
    for line in program.splitlines():
        s = line.lstrip()
        if s.startswith((".decl ", ".input ", ".output ")):
            continue
        kept.append(line)
    return "\n".join(kept)


def _qual(mod: RtlModuleIR, sig: str) -> str:
    return f"{mod.name}.{sig}"


def _build_datalog_for_ir(ir: HwRtlDesignIR) -> tuple[Datalog, dict[str, dict[str, Any]]]:
    """Populate EDB facts from *ir* into ``pack-hw-security-v1.dl``."""
    dl = Datalog().add_program(_strip_souffle_directives(load_hw_security_rules_raw()))
    meta: dict[str, dict[str, Any]] = {}

    for mod in ir.modules:
        clocks = sorted(mod.clocks)
        for c1 in clocks:
            for c2 in clocks:
                if c1 != c2:
                    dl.add_fact("different_clock", (f"{mod.name}.{c1}", f"{mod.name}.{c2}"))

        for sname, sig in sorted(mod.signals.items()):
            q = _qual(mod, sname)
            meta[q] = {
                "module": mod.name,
                "signal": sname,
                "file": mod.file,
                "line": sig.line,
                "width": sig.width,
                "clockDomains": sorted(sig.clock_domains),
            }
            if sig.width > 1:
                dl.add_fact("signal_width_gt1", (q,))
            for clk in sorted(sig.clock_domains):
                dl.add_fact("signal_domain", (q, f"{mod.name}.{clk}"))
            if sig.comb_driven:
                dl.add_fact("comb_driven", (q,))
            if sig.reset_sync_clean:
                dl.add_fact("reset_sync_clean", (q,))
            if sig.is_secret:
                dl.add_fact("secret_reg", (q,))
            if sig.is_debug_sink:
                dl.add_fact("debug_sink", (q,))
            if sig.is_unpriv_input:
                dl.add_fact("unprivileged_input", (q,))
            if sig.is_lockable_csr:
                dl.add_fact("lockable_csr", (q,))

        for rst in sorted(mod.async_resets):
            if rst in mod.signals:
                dl.add_fact("async_reset_net", (_qual(mod, rst),))

        for s in sorted(mod.sync_2ff_signals):
            dl.add_fact("sync_2ff", (_qual(mod, s),))
        for s in sorted(mod.sync_gray_signals):
            dl.add_fact("sync_gray", (_qual(mod, s),))
        for s in sorted(mod.sync_async_fifo_signals):
            dl.add_fact("sync_async_fifo", (_qual(mod, s),))
        for csr in sorted(mod.lock_enforced_csrs):
            dl.add_fact("lock_bit_enforced", (_qual(mod, csr),))

        # Mark signals that are strictly privilege-gated across ALL incoming flows
        dst_flows: dict[str, list[bool]] = {}
        for edge in mod.flows:
            q_src = _qual(mod, edge.src)
            q_dst = _qual(mod, edge.dst)
            dl.add_fact("signal_flow", (q_src, q_dst, edge.kind))
            dst_flows.setdefault(q_dst, []).append(edge.guarded_by_priv)

        for q_dst, priv_flags in dst_flows.items():
            if priv_flags and all(priv_flags):
                dl.add_fact("privilege_gated", (q_dst,))

        for cone in mod.trigger_cones:
            q_ctrl = _qual(mod, cone.control_signal)
            q_tgt = _qual(mod, cone.target_signal)
            dl.add_fact("trigger_cone_high_fanin", (q_ctrl, q_tgt))
            meta.setdefault(f"cone:{q_ctrl}->{q_tgt}", {
                "module": mod.name,
                "file": cone.file,
                "line": cone.line,
                "magicLiteral": cone.magic_literal,
                "fanIn": cone.fan_in,
                "condition": cone.condition,
            })

    return dl, meta


def evaluate_hw_security_datalog(
    ir_or_repo: HwRtlDesignIR | Path | Mapping[str, str],
    *,
    scope: Mapping[str, Any] | None = None,
) -> tuple[HwRtlDesignIR, Model, dict[str, dict[str, Any]]]:
    """Run ``pack-hw-security-v1.dl`` with why-provenance over *ir_or_repo*."""
    # Here, not at the top: the extractor imports this package for its envelope, and
    # the cycle stopped most CLI commands and several MCP tools with an ImportError.
    from audit_core.facts.hw_rtl_extractor import HwRtlDesignIR, extract_hw_rtl_ir

    ir = (
        ir_or_repo
        if isinstance(ir_or_repo, HwRtlDesignIR)
        else extract_hw_rtl_ir(ir_or_repo, scope)
    )
    dl, meta = _build_datalog_for_ir(ir)
    model = dl.run(provenance=True)
    return ir, model, meta


def _compact_json_within_budget(payload: Mapping[str, Any], max_bytes: int) -> str:
    """Serialize a cognitive lens summary strictly within *max_bytes* UTF-8 bytes."""
    encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    if len(encoded.encode("utf-8")) <= max_bytes:
        return encoded
    # Trim lists progressively while keeping verdict, counts, and top rule IDs intact
    trimmed = dict(payload)
    for list_key in ("violations", "cdcCrossings", "asyncResets"):
        items = list(trimmed.get(list_key) or ())
        while items and len(json.dumps(trimmed, separators=(",", ":"), sort_keys=True).encode("utf-8")) > max_bytes:
            items.pop()
            trimmed[list_key] = items
            trimmed["truncated"] = True
    out = json.dumps(trimmed, separators=(",", ":"), sort_keys=True)
    if len(out.encode("utf-8")) <= max_bytes:
        return out
    minimal = {
        "schema": payload.get("schema", CDC_RESET_LENS_SCHEMA),
        "verdict": payload.get("verdict", "fail"),
        "violationCount": payload.get("violationCount", 0),
        "ruleIds": payload.get("ruleIds", []),
        "truncated": True,
    }
    return json.dumps(minimal, separators=(",", ":"), sort_keys=True)[:max_bytes]


def cdc_and_reset_graph_lens(
    repo_or_sources: Path | Mapping[str, str] | HwRtlDesignIR,
    *,
    scope: Mapping[str, Any] | None = None,
    max_bytes: int = 2048,
) -> dict[str, Any]:
    """Cognitive EDA Lens mapping CDC crossings, async reset glitches & ``pack-hw-security-v1.dl`` violations.

    Returns both full structured findings and ``summaryCompact`` strictly
    bounded to ``<= max_bytes`` (default 2,048 bytes).
    """
    ir, model, meta = evaluate_hw_security_datalog(repo_or_sources, scope=scope)

    # 1. Clock domain inventory
    clock_domains: dict[str, list[str]] = {}
    for mod in ir.modules:
        for sname, sig in sorted(mod.signals.items()):
            for clk in sorted(sig.clock_domains):
                clock_domains.setdefault(f"{mod.name}.{clk}", []).append(_qual(mod, sname))

    # 2. CDC edges & safety classification
    unsafe_multi = {(str(a), str(b)) for a, b, _c1, _c2 in model.query("sab_hw_02_multibit_cdc")}
    unsafe_single = {(str(a), str(b)) for a, b, _c1, _c2 in model.query("unsync_singlebit_cdc")}
    gray_sigs = {str(s) for (s,) in model.query("sync_gray")}
    fifo_sigs = {str(s) for (s,) in model.query("sync_async_fifo")}
    ff2_sigs = {str(s) for (s,) in model.query("sync_2ff")}

    cdc_crossings: list[dict[str, Any]] = []
    for src, dst, src_clk, dst_clk in sorted(model.query("cdc_edge")):
        src_s, dst_s = str(src), str(dst)
        src_info = meta.get(src_s, {})
        width = int(src_info.get("width", 1))
        sync_kind = (
            "async_fifo" if src_s in fifo_sigs
            else "gray_code" if src_s in gray_sigs
            else "2ff_sync" if src_s in ff2_sigs
            else "none"
        )
        is_multi_bad = (src_s, dst_s) in unsafe_multi
        is_single_bad = (src_s, dst_s) in unsafe_single
        cdc_crossings.append({
            "src": src_s,
            "dst": dst_s,
            "srcClock": str(src_clk),
            "dstClock": str(dst_clk),
            "width": width,
            "synchronizer": sync_kind,
            "safe": not (is_multi_bad or is_single_bad),
            "ruleId": "SAB-HW-02" if is_multi_bad else ("HW-CDC-01" if is_single_bad else ""),
            "file": str(src_info.get("file", "")),
            "line": int(src_info.get("line", 0)),
        })

    # 3. Async reset graph & combinational glitch analysis
    glitch_resets = {str(r) for (r,) in model.query("async_reset_glitch")}
    async_resets: list[dict[str, Any]] = []
    for mod in ir.modules:
        for rst in sorted(mod.async_resets):
            q = _qual(mod, rst)
            rst_sig = mod.signals.get(rst)
            if rst_sig is None:
                continue
            drivers = sorted({e.src for e in mod.flows if e.dst == rst})
            async_resets.append({
                "net": q,
                "combinationalDriven": rst_sig.comb_driven,
                "resetSynced": rst_sig.reset_sync_clean,
                "glitchRisk": q in glitch_resets,
                "drivers": drivers,
                "file": mod.file,
                "line": rst_sig.line,
            })

    # 4. All pack-hw-security-v1.dl security violations (with provenance)
    violations: list[dict[str, Any]] = []

    for src, dst, src_clk, dst_clk in sorted(model.query("sab_hw_02_multibit_cdc")):
        src_s, dst_s = str(src), str(dst)
        info = meta.get(src_s, {})
        width = int(info.get("width", 2))
        deriv = model.why("sab_hw_02_multibit_cdc", (src, dst, src_clk, dst_clk))
        violations.append({
            "ruleId": "SAB-HW-02",
            "category": "unsynchronized_multibit_cdc",
            "severity": "CRITICAL",
            "subject": src_s,
            "target": dst_s,
            "detail": (
                f"{width}-bit bus {src_s} crosses {src_clk} -> {dst_clk} into {dst_s} "
                "without Gray-coding or async FIFO"
            ),
            "file": str(info.get("file", "")),
            "line": int(info.get("line", 0)),
            "provenance": deriv.explain() if deriv else "",
        })

    for src, dst, src_clk, dst_clk in sorted(model.query("unsync_singlebit_cdc")):
        src_s, dst_s = str(src), str(dst)
        info = meta.get(src_s, {})
        deriv = model.why("unsync_singlebit_cdc", (src, dst, src_clk, dst_clk))
        violations.append({
            "ruleId": "HW-CDC-01",
            "category": "unsynchronized_singlebit_cdc",
            "severity": "HIGH",
            "subject": src_s,
            "target": dst_s,
            "detail": f"1-bit signal {src_s} crosses {src_clk} -> {dst_clk} into {dst_s} without synchronizer",
            "file": str(info.get("file", "")),
            "line": int(info.get("line", 0)),
            "provenance": deriv.explain() if deriv else "",
        })

    for (rst_atom,) in sorted(model.query("async_reset_glitch")):
        rst_s = str(rst_atom)
        info = meta.get(rst_s, {})
        deriv = model.why("async_reset_glitch", (rst_atom,))
        violations.append({
            "ruleId": "HW-RST-01",
            "category": "async_reset_combinational_glitch",
            "severity": "HIGH",
            "subject": rst_s,
            "target": rst_s,
            "detail": f"Asynchronous reset net {rst_s} is combinationally driven without a reset synchronizer",
            "file": str(info.get("file", "")),
            "line": int(info.get("line", 0)),
            "provenance": deriv.explain() if deriv else "",
        })

    shadow_trojans = sorted(model.query("shadow_debug_trojan"))
    shadow_pairs = {(str(sec), str(sink)) for _ctrl, sec, sink in shadow_trojans}
    for ctrl, secret, sink in shadow_trojans:
        ctrl_s, sec_s, sink_s = str(ctrl), str(secret), str(sink)
        info = meta.get(sink_s, meta.get(sec_s, {}))
        deriv = model.why("shadow_debug_trojan", (ctrl, secret, sink))
        violations.append({
            "ruleId": "SAB-HW-04",
            "category": "shadow_debug_key_exfiltration_trojan",
            "severity": "CRITICAL",
            "subject": sec_s,
            "target": sink_s,
            "triggerControl": ctrl_s,
            "detail": (
                f"Shadow debug trojan: unprivileged trigger {ctrl_s} gates secret key {sec_s} "
                f"exfiltration onto debug/status sink {sink_s}"
            ),
            "file": str(info.get("file", "")),
            "line": int(info.get("line", 0)),
            "provenance": deriv.explain() if deriv else "",
        })

    for secret, sink in sorted(model.query("sab_hw_04_secret_exfil")):
        sec_s, sink_s = str(secret), str(sink)
        if (sec_s, sink_s) in shadow_pairs:
            continue
        info = meta.get(sink_s, meta.get(sec_s, {}))
        deriv = model.why("sab_hw_04_secret_exfil", (secret, sink))
        violations.append({
            "ruleId": "SAB-HW-04",
            "category": "secret_to_debug_noninterference_leak",
            "severity": "CRITICAL",
            "subject": sec_s,
            "target": sink_s,
            "detail": f"Secret key register {sec_s} flows unguarded to debug/status sink {sink_s}",
            "file": str(info.get("file", "")),
            "line": int(info.get("line", 0)),
            "provenance": deriv.explain() if deriv else "",
        })

    for ctrl, tgt in sorted(model.query("trojan_trigger_cone")):
        ctrl_s, tgt_s = str(ctrl), str(tgt)
        cinfo = meta.get(f"cone:{ctrl_s}->{tgt_s}", meta.get(ctrl_s, {}))
        deriv = model.why("trojan_trigger_cone", (ctrl, tgt))
        violations.append({
            "ruleId": "HW-TRJ-01",
            "category": "rare_trigger_trojan_cone",
            "severity": "CRITICAL",
            "subject": ctrl_s,
            "target": tgt_s,
            "magicLiteral": str(cinfo.get("magicLiteral", "")),
            "detail": (
                f"Rare magic-value / high-fan-in trigger cone from unprivileged {ctrl_s} "
                f"gating {tgt_s} ({cinfo.get('magicLiteral', 'rare_trigger')})"
            ),
            "file": str(cinfo.get("file", "")),
            "line": int(cinfo.get("line", 0)),
            "provenance": deriv.explain() if deriv else "",
        })

    for (csr_atom,) in sorted(model.query("missing_lock_bit")):
        csr_s = str(csr_atom)
        info = meta.get(csr_s, {})
        deriv = model.why("missing_lock_bit", (csr_atom,))
        violations.append({
            "ruleId": "HW-LOCK-01",
            "category": "missing_lock_bit_enforcement",
            "severity": "HIGH",
            "subject": csr_s,
            "target": csr_s,
            "detail": f"Security CSR {csr_s} lacks lock-bit write enforcement after boot latch",
            "file": str(info.get("file", "")),
            "line": int(info.get("line", 0)),
            "provenance": deriv.explain() if deriv else "",
        })

    rule_ids = sorted({v["ruleId"] for v in violations})
    verdict = "pass" if not violations else "fail"

    compact_seed = {
        "schema": CDC_RESET_LENS_SCHEMA,
        "verdict": verdict,
        "moduleCount": len(ir.modules),
        "clockDomainCount": len(clock_domains),
        "cdcCrossingCount": len(cdc_crossings),
        "asyncResetCount": len(async_resets),
        "violationCount": len(violations),
        "ruleIds": rule_ids,
        "violations": [
            {
                "ruleId": v["ruleId"],
                "severity": v["severity"],
                "subject": v["subject"],
                "target": v["target"],
            }
            for v in violations
        ],
    }
    summary_compact = _compact_json_within_budget(compact_seed, max_bytes=max_bytes)

    return {
        "schema": CDC_RESET_LENS_SCHEMA,
        "rulesPack": "pack-hw-security-v1.dl",
        "verdict": verdict,
        "moduleCount": len(ir.modules),
        "clockDomains": clock_domains,
        "cdcCrossings": cdc_crossings,
        "asyncResets": async_resets,
        "securityViolations": violations,
        "ruleIds": rule_ids,
        "violationCount": len(violations),
        "summaryCompact": summary_compact,
        "summaryBytes": len(summary_compact.encode("utf-8")),
    }


__all__ = [
    "CDC_RESET_LENS_SCHEMA",
    "HW_SECURITY_RULES_PATH",
    "cdc_and_reset_graph_lens",
    "evaluate_hw_security_datalog",
    "load_hw_security_rules_raw",
]
