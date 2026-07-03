"""cosmwasm-check integration for the CosmWasm pack.

Runs ``cosmwasm-check`` over the compiled Wasm to validate it is a deployable
CosmWasm contract (required exports, capabilities, no floating point) and
normalises any failure into a finding. Skips gracefully when the binary or the
Wasm artefact is absent.
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.cosmwasm.findings import Finding
from audit_core.cosmwasm.toolspec import ToolSpec, register_tool
from audit_core.runner import run, which

_DETECTOR = "cosmwasm.cosmwasm-check"
_CATEGORY = "wasm-validity"

register_tool(ToolSpec(
    name="cosmwasm-check",
    binary="cosmwasm-check",
    purpose="Validate the compiled Wasm is a deployable CosmWasm contract",
    install_hint="cargo install cosmwasm-check",
))

_FAIL = re.compile(r"(?i):\s*failed|error[:\s]|not a valid|missing|unsupported")


def _find_wasm(contract_dir: Path) -> Path | None:
    wasms = sorted(contract_dir.glob("target/wasm32-unknown-unknown/release/*.wasm"))
    wasms += sorted(contract_dir.glob("*.wasm"))
    return wasms[0] if wasms else None


def parse_output(text: str) -> list[dict]:
    """Extract validity failures from cosmwasm-check output."""
    out: list[dict] = []
    for line in text.splitlines():
        if _FAIL.search(line) and "0 failed" not in line:
            out.append({"message": line.strip()})
    return out


def run_cosmwasm_check(contract_dir: Path, *, skip_tools: bool = False,
                       timeout: int = 120) -> dict:
    """Run cosmwasm-check over the compiled Wasm and normalise failures."""
    contract_dir = Path(contract_dir).resolve()
    result: dict = {"tool": "cosmwasm-check", "ran": False, "ok": False,
                    "skippedReason": "", "findings": []}
    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
        return result
    if not which("cosmwasm-check"):
        result["skippedReason"] = "cosmwasm-check not found on PATH"
        return result
    wasm = _find_wasm(contract_dir)
    if wasm is None:
        result["skippedReason"] = "no Wasm artefact (build the contract first)"
        return result

    proc = run(["cosmwasm-check", str(wasm)], cwd=contract_dir, timeout=timeout)
    failures = parse_output((proc.stdout or "") + "\n" + (proc.stderr or ""))
    result["ran"] = True
    result["ok"] = proc.returncode == 0 and not failures
    result["findings"] = [
        Finding(
            detector=_DETECTOR, category=_CATEGORY, severity="high", confidence=0.8,
            message=f["message"], file=str(wasm.relative_to(contract_dir)),
        ).to_dict()
        for f in failures
    ]
    return result
