"""Concrete ``systems_native`` substrate adapter (`basanos.substrate-v1`)."""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, ClassVar

from audit_core.facts.schema import FactBundle
from audit_core.facts.systems_extractor import extract_systems_facts, extract_systems_skeleton
from audit_core.substrates.protocol import SubstrateAdapter, SubstrateDetection, SubstrateId
from audit_core.substrates.scoping import is_excluded_path

_UNSAFE_RE = re.compile(r"\bunsafe\s*(?:\{|fn\b|extern\b|impl\b)")


class SystemsNativeAdapter(SubstrateAdapter):
    """Rust / C / C++ / Go / Wasm native systems verification substrate."""

    substrate_id: ClassVar[SubstrateId] = SubstrateId.SYSTEMS_NATIVE
    display_name: ClassVar[str] = "Systems Native (Rust / C / C++ / Go / Wasm)"
    extensions: ClassVar[tuple[str, ...]] = (".rs", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".go")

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
        if (repo / "Cargo.toml").is_file():
            frameworks.append("cargo")
        if (repo / "CMakeLists.txt").is_file():
            frameworks.append("cmake")
        if (repo / "compile_commands.json").is_file():
            frameworks.append("compile_commands")
        if (repo / "go.mod").is_file():
            frameworks.append("go")

        unsafe_count = 0
        for rel in files:
            p = repo / rel
            if not p.is_file():
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if rel.endswith(".rs"):
                unsafe_count += len(_UNSAFE_RE.findall(text))
            elif Path(rel).suffix.lower() in (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"):
                unsafe_count += 1

        detected = bool(files) or bool(frameworks)
        return SubstrateDetection(
            substrate=self.substrate_id,
            detected=detected,
            confidence=1.0 if files else (0.7 if frameworks else 0.0),
            files=tuple(sorted(set(files))),
            frameworks=tuple(frameworks),
            signals={"unsafeBlockCount": unsafe_count},
        )

    def extract_facts(
        self, repo: Path, scope: Mapping[str, Any] | None = None
    ) -> FactBundle:
        return extract_systems_facts(repo, scope)

    def extract_skeleton(
        self, repo: Path, scope: Mapping[str, Any] | None = None
    ) -> dict[str, Any]:
        return extract_systems_skeleton(repo, scope)

    def applicable_tools(self, detection: SubstrateDetection) -> frozenset[str]:
        if not detection.detected:
            return frozenset()
        tools = {
            "macro_and_layout_expand",
            "laplace_trace_inspect",
            "fault_schedule_probe",
            "prepare_harness_stages",
            "apply_harness_stages",
        }
        if detection.signals.get("unsafeBlockCount", 0) > 0:
            tools.add("unsafe_ffi_scan")
        return frozenset(tools)
