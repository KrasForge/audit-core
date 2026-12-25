"""Concrete ``supply_chain`` substrate adapter (`basanos.substrate-v1`)."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any, ClassVar

from audit_core.facts.schema import FactBundle
from audit_core.substrates.protocol import SubstrateAdapter, SubstrateDetection, SubstrateId
from audit_core.substrates.scoping import (
    collect_multi_substrate_dependencies,
    is_excluded_path,
)

_LOCKFILES = frozenset({
    "Cargo.lock",
    "uv.lock",
    "package-lock.json",
    "pom.xml",
    "gradle.lockfile",
    "compile_commands.json",
    "CMakeLists.txt",
    ".terraform.lock.hcl",
})
_BUILD_HOOKS = frozenset({"build.rs", "setup.py"})


class SupplyChainAdapter(SubstrateAdapter):
    """Lockfile, SBOM, and install/build-hook supply chain verification substrate."""

    substrate_id: ClassVar[SubstrateId] = SubstrateId.SUPPLY_CHAIN
    display_name: ClassVar[str] = "Supply Chain (Lockfiles / SBOM / Build Hooks)"
    extensions: ClassVar[tuple[str, ...]] = (".lock",)

    def detect(
        self, repo: Path, scope: Mapping[str, Any] | None = None
    ) -> SubstrateDetection:
        del scope
        repo = Path(repo)
        files: list[str] = []
        hooks: list[str] = []
        for path in sorted(repo.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(repo).as_posix()
            excluded, _ = is_excluded_path(rel)
            if excluded:
                continue
            if path.name in _LOCKFILES:
                files.append(rel)
            elif path.name in _BUILD_HOOKS:
                hooks.append(rel)
                files.append(rel)

        detected = bool(files)
        return SubstrateDetection(
            substrate=self.substrate_id,
            detected=detected,
            confidence=1.0 if files else 0.0,
            files=tuple(sorted(set(files))),
            frameworks=tuple(sorted({Path(f).name for f in files})),
            signals={"buildHooks": sorted(hooks), "lockfileCount": len(files) - len(hooks)},
        )

    def extract_facts(
        self, repo: Path, scope: Mapping[str, Any] | None = None
    ) -> FactBundle:
        del scope
        repo = Path(repo)
        bundle = FactBundle()
        for dep in collect_multi_substrate_dependencies(repo):
            bundle.add("dependencies", dep.to_fact_row())
        bundle.validate()
        return bundle

    def extract_skeleton(
        self, repo: Path, scope: Mapping[str, Any] | None = None
    ) -> dict[str, Any]:
        del scope
        deps = collect_multi_substrate_dependencies(repo)
        return {
            "substrate": "supply_chain",
            "totalDependencies": len(deps),
            "ecosystems": sorted({d.ecosystem for d in deps}),
            "files": [],
        }

    def applicable_tools(self, detection: SubstrateDetection) -> frozenset[str]:
        if not detection.detected:
            return frozenset()
        return frozenset({"sbom", "laplace_trace_inspect", "fault_schedule_probe"})
