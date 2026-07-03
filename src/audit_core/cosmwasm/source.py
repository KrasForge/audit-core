"""Heuristic CosmWasm source scanner.

Detects the contract's entry-point set (instantiate / execute / query / migrate
/ sudo / reply and the IBC hooks) and surfaces the risk-bearing ones
(migrate, reply, IBC), plus the execute match arms detectors reason over.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from audit_core.cosmwasm.detectors import SourceFile

_STANDARD_ENTRY = ("instantiate", "execute", "query", "migrate", "sudo", "reply")
_IBC_ENTRY = (
    "ibc_channel_open", "ibc_channel_connect", "ibc_channel_close",
    "ibc_packet_receive", "ibc_packet_ack", "ibc_packet_timeout",
)
_ALL_ENTRY = _STANDARD_ENTRY + _IBC_ENTRY
# The risk-bearing entry points detectors care about.
RISK_ENTRY = ("migrate", "reply") + _IBC_ENTRY

_ENTRY_RE = re.compile(
    r"pub\s+fn\s+(" + "|".join(_ALL_ENTRY) + r")\s*(?:<[^>]*>)?\s*\("
)


@dataclass
class ExecuteArm:
    """One arm of the execute() match on ExecuteMsg."""

    variant: str
    body: str
    file: str
    line: int


def load_contract(contract_dir: Path) -> list[SourceFile]:
    contract_dir = Path(contract_dir)
    sources: list[SourceFile] = []
    for path in sorted(contract_dir.rglob("*.rs")):
        parts = set(path.parts)
        if "target" in parts or ".git" in parts:
            continue
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        sources.append(SourceFile(str(path.relative_to(contract_dir)), text))
    return sources


def entry_points(sources: list[SourceFile]) -> list[str]:
    """Entry-point functions present in the contract, in canonical order."""
    found: set[str] = set()
    for sf in sources:
        found.update(_ENTRY_RE.findall(sf.text))
    return [e for e in _ALL_ENTRY if e in found]


def risk_entry_points(present: list[str]) -> list[str]:
    return [e for e in present if e in RISK_ENTRY]


def has_ibc(present: list[str]) -> bool:
    return any(e in _IBC_ENTRY for e in present)


def _fn_body(text: str, brace_pos: int) -> int:
    depth = 0
    for i in range(brace_pos, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text)


def execute_arms(sources: list[SourceFile]) -> list[ExecuteArm]:
    """Best-effort extraction of the execute() match arms and their bodies.

    Matches ``ExecuteMsg::Variant { .. } => { body }`` and the ``=> expr,`` form.
    """
    arms: list[ExecuteArm] = []
    arm_re = re.compile(
        r"ExecuteMsg::(?P<variant>\w+)\s*(?:\{[^}]*\}|\([^)]*\))?\s*=>\s*"
    )
    for sf in sources:
        text = sf.text
        for m in arm_re.finditer(text):
            rest = text[m.end():]
            if rest.lstrip().startswith("{"):
                brace = text.index("{", m.end())
                body = text[brace + 1:_fn_body(text, brace)]
            else:
                end = rest.find(",")
                body = rest[:end if end != -1 else len(rest)]
            arms.append(ExecuteArm(
                variant=m.group("variant"),
                body=body,
                file=sf.path,
                line=text.count("\n", 0, m.start()) + 1,
            ))
    return arms
