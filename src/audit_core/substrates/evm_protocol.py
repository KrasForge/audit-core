"""Concrete ``evm_protocol`` substrate adapter (`basanos.substrate-v1`)."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any, ClassVar

from audit_core.facts.evm_extractor import extract_evm_facts, extract_evm_p1_artifacts
from audit_core.facts.schema import FactBundle
from audit_core.substrates.protocol import SubstrateAdapter, SubstrateDetection, SubstrateId
from audit_core.substrates.scoping import is_excluded_path


class EvmProtocolAdapter(SubstrateAdapter):
    """Solidity / Vyper / Yul EVM smart contract verification substrate."""

    substrate_id: ClassVar[SubstrateId] = SubstrateId.EVM_PROTOCOL
    display_name: ClassVar[str] = "EVM Smart Contract Protocol"
    extensions: ClassVar[tuple[str, ...]] = (".sol", ".vy", ".yul")

    def detect(
        self, repo: Path, scope: Mapping[str, Any] | None = None
    ) -> SubstrateDetection:
        repo = Path(repo)
        files: list[str] = []
        if scope and isinstance(scope.get("inScope"), list) and scope["inScope"]:
            for entry in scope["inScope"]:
                if isinstance(entry, str) and entry.endswith(self.extensions):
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
        if (repo / "foundry.toml").is_file():
            frameworks.append("foundry")
        if any((repo / f).is_file() for f in ("hardhat.config.js", "hardhat.config.ts")):
            frameworks.append("hardhat")
        if (repo / "ape-config.yaml").is_file():
            frameworks.append("ape")

        detected = bool(files) or bool(frameworks)
        return SubstrateDetection(
            substrate=self.substrate_id,
            detected=detected,
            confidence=1.0 if files else (0.7 if frameworks else 0.0),
            files=tuple(sorted(set(files))),
            frameworks=tuple(frameworks),
            signals={
                "hasVyper": any(f.endswith(".vy") for f in files),
                "hasSolidity": any(f.endswith(".sol") for f in files),
                "hasLedgerStateMachine": detected,
            },
        )

    def extract_facts(
        self, repo: Path, scope: Mapping[str, Any] | None = None
    ) -> FactBundle:
        return extract_evm_facts(repo, scope)

    def extract_skeleton(
        self, repo: Path, scope: Mapping[str, Any] | None = None
    ) -> dict[str, Any]:
        return extract_evm_p1_artifacts(repo, scope)["skeleton"]

    def applicable_tools(self, detection: SubstrateDetection) -> frozenset[str]:
        if not detection.detected:
            return frozenset()
        tools = {
            "scan_all",
            "conservation_scan",
            "pause_coverage_scan",
            "chora_sweep",
            "halmos_check",
            "storage_layout_viz",
        }
        if detection.signals.get("hasVyper"):
            tools.add("vyper_scan")
        return frozenset(tools)
