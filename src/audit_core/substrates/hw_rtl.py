"""Concrete ``hw_rtl`` substrate adapter (``basanos.substrate-v1``, ADR-0018 / MORPHE-103, 113)."""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, ClassVar

# The extractor is imported where it is used. It imports `agent_tools`, which imports this
# package, so at the top of the file it failed whenever `audit_core.facts` came first.
from audit_core.facts.schema import FactBundle
from audit_core.substrates.protocol import SubstrateAdapter, SubstrateDetection, SubstrateId
from audit_core.substrates.scoping import is_excluded_path

_CRYPTO_HINT_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:aes|sha256|sha3|keccak|chacha|ecdsa|rsa|hmac|gcm|sbox|subbytes)(?:[^a-z0-9]|$|_)",
    re.IGNORECASE,
)
_NDA_PDK_RE = re.compile(r"\bpdk_nda_airgap\s*=\s*true\b", re.IGNORECASE)


class HwRtlAdapter(SubstrateAdapter):
    """SystemVerilog / Verilog / Yosys RTLIL hardware assurance substrate (ADR-0018)."""

    substrate_id: ClassVar[SubstrateId] = SubstrateId.HW_RTL
    display_name: ClassVar[str] = "Hardware RTL (SystemVerilog / Verilog / RTLIL)"
    extensions: ClassVar[tuple[str, ...]] = (".sv", ".svh", ".v", ".vh", ".il", ".rtlil")

    def detect(
        self, repo: Path, scope: Mapping[str, Any] | None = None
    ) -> SubstrateDetection:
        repo = Path(repo)
        files: list[str] = []
        if scope and isinstance(scope.get("inScope"), list) and scope["inScope"]:
            for entry in scope["inScope"]:
                if isinstance(entry, str) and Path(entry).suffix.lower() in self.extensions:
                    files.append(entry)
        else:
            for path in sorted(repo.rglob("*")):
                if not path.is_file() or path.suffix.lower() not in self.extensions:
                    continue
                rel = path.relative_to(repo).as_posix()
                excluded, _ = is_excluded_path(rel)
                if not excluded:
                    files.append(rel)

        frameworks: list[str] = []
        if any(f.endswith((".sv", ".svh")) for f in files):
            frameworks.append("systemverilog")
        if any(f.endswith((".v", ".vh")) for f in files):
            frameworks.append("verilog")
        if any(f.endswith((".il", ".rtlil")) for f in files):
            frameworks.append("rtlil")
        if (repo / "Bender.yml").is_file():
            frameworks.append("bender")
        if any(repo.glob("*.core")):
            frameworks.append("fusesoc")
        if any(repo.glob("*.sby")):
            frameworks.append("symbiyosys")

        has_crypto = False
        has_nda_pdk = False
        clock_domains: set[str] = set()
        if files:
            from audit_core.facts.hw_rtl_extractor import extract_hw_rtl_ir

            ir = extract_hw_rtl_ir(repo, scope)
            for mod in ir.modules:
                clock_domains.update(mod.clocks)
            for rel in files:
                p = repo / rel
                if p.is_file():
                    text = p.read_text(encoding="utf-8", errors="replace")
                    if _CRYPTO_HINT_RE.search(text):
                        has_crypto = True
        for cfg_name in ("hardware-eda.toml", "pdk.toml"):
            cfg_path = repo / cfg_name
            if cfg_path.is_file():
                if _NDA_PDK_RE.search(cfg_path.read_text(encoding="utf-8", errors="replace")):
                    has_nda_pdk = True

        detected = bool(files)
        return SubstrateDetection(
            substrate=self.substrate_id,
            detected=detected,
            confidence=1.0 if files else 0.0,
            files=tuple(sorted(set(files))),
            frameworks=tuple(frameworks),
            signals={
                "rtlFileCount": len(files),
                "clockDomainCount": len(clock_domains),
                "hasClockDomainCrossings": len(clock_domains) > 1,
                "hasCryptoDatapath": has_crypto,
                "pdkNdaAirgap": has_nda_pdk,
            },
        )

    def extract_facts(
        self, repo: Path, scope: Mapping[str, Any] | None = None
    ) -> FactBundle:
        from audit_core.facts.hw_rtl_extractor import extract_hw_rtl_facts

        return extract_hw_rtl_facts(repo, scope)

    def extract_skeleton(
        self, repo: Path, scope: Mapping[str, Any] | None = None
    ) -> dict[str, Any]:
        from audit_core.facts.hw_rtl_extractor import extract_hw_rtl_skeleton

        return extract_hw_rtl_skeleton(repo, scope)

    def applicable_tools(self, detection: SubstrateDetection) -> frozenset[str]:
        if not detection.detected:
            return frozenset()
        return frozenset({
            "cdc_and_reset_graph_lens",
            "hw_security_datalog_scan",
            "rtl_hierarchy_and_ports",
        })


__all__ = ["HwRtlAdapter"]
