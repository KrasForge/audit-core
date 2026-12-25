"""Concrete ``app_service`` substrate adapter (`basanos.substrate-v1`)."""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, ClassVar

from audit_core.facts.app_extractor import extract_app_facts, extract_app_skeleton
from audit_core.facts.schema import FactBundle
from audit_core.substrates.protocol import SubstrateAdapter, SubstrateDetection, SubstrateId
from audit_core.substrates.scoping import is_excluded_path

_TENANT_DB_RE = re.compile(
    r"\b(?:ROW\s+LEVEL\s+SECURITY|CREATE\s+POLICY|tenant_id|owner_id|org_id|"
    r"@Entity|SQLAlchemy|psycopg|prisma\.|JpaRepository)\b",
    re.IGNORECASE,
)


class AppServiceAdapter(SubstrateAdapter):
    """Python / FastAPI / Java / Spring / Node / TS / MCP / SQL application substrate."""

    substrate_id: ClassVar[SubstrateId] = SubstrateId.APP_SERVICE
    display_name: ClassVar[str] = "Application Service (Python / Java / TS / MCP / SQL)"
    extensions: ClassVar[tuple[str, ...]] = (".py", ".java", ".kt", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".sql")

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
        if (repo / "pyproject.toml").is_file() or (repo / "uv.lock").is_file():
            frameworks.append("python")
        if (repo / "package.json").is_file():
            frameworks.append("node")
        if (repo / "pom.xml").is_file():
            frameworks.append("maven")
        if (repo / "build.gradle").is_file() or (repo / "build.gradle.kts").is_file():
            frameworks.append("gradle")

        multi_principal = 0
        for rel in files:
            p = repo / rel
            if not p.is_file():
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if _TENANT_DB_RE.search(text):
                multi_principal += 1

        detected = bool(files)
        return SubstrateDetection(
            substrate=self.substrate_id,
            detected=detected,
            confidence=1.0 if files else 0.0,
            files=tuple(sorted(set(files))),
            frameworks=tuple(frameworks),
            signals={"multiPrincipalStorageCount": multi_principal},
        )

    def extract_facts(
        self, repo: Path, scope: Mapping[str, Any] | None = None
    ) -> FactBundle:
        return extract_app_facts(repo, scope)

    def extract_skeleton(
        self, repo: Path, scope: Mapping[str, Any] | None = None
    ) -> dict[str, Any]:
        return extract_app_skeleton(repo, scope)

    def applicable_tools(self, detection: SubstrateDetection) -> frozenset[str]:
        if not detection.detected:
            return frozenset()
        tools = {"guard_chain_inspect", "prepare_harness_stages", "apply_harness_stages"}
        if detection.signals.get("multiPrincipalStorageCount", 0) > 0:
            tools.add("tenant_rls_scan")
        return frozenset(tools)
