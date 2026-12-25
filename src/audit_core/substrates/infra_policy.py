"""Concrete ``infra_policy`` substrate adapter (`basanos.substrate-v1`)."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any, ClassVar

from audit_core.facts.infra_extractor import extract_infra_facts, extract_infra_skeleton
from audit_core.facts.schema import FactBundle
from audit_core.substrates.protocol import SubstrateAdapter, SubstrateDetection, SubstrateId
from audit_core.substrates.scoping import is_excluded_path


class InfraPolicyAdapter(SubstrateAdapter):
    """Kubernetes / Talos / Cilium / Kyverno / OPA Rego / Terraform / NixOS / systemd / Bubblewrap / nftables / RLS."""

    substrate_id: ClassVar[SubstrateId] = SubstrateId.INFRA_POLICY
    display_name: ClassVar[str] = "Infrastructure & Policy (K8s / Cilium / NixOS / systemd / bwrap / nftables / RLS)"
    extensions: ClassVar[tuple[str, ...]] = (
        ".yaml", ".yml", ".rego", ".tf", ".hcl",
        ".nix", ".service", ".slice", ".socket", ".nft", ".bwrap",
    )

    def detect(
        self, repo: Path, scope: Mapping[str, Any] | None = None
    ) -> SubstrateDetection:
        repo = Path(repo)
        files: list[str] = []
        if scope and isinstance(scope.get("inScope"), list) and scope["inScope"]:
            for entry in scope["inScope"]:
                if isinstance(entry, str) and (
                    Path(entry).suffix.lower() in self.extensions
                    or Path(entry).name.startswith("Dockerfile")
                ):
                    files.append(entry)
        else:
            for path in sorted(repo.rglob("*")):
                if not path.is_file():
                    continue
                if path.suffix.lower() not in self.extensions and not path.name.startswith("Dockerfile"):
                    continue
                rel = path.relative_to(repo).as_posix()
                excluded, _ = is_excluded_path(rel)
                if not excluded:
                    files.append(rel)

        frameworks: list[str] = []
        if any(f.endswith(".tf") for f in files):
            frameworks.append("terraform")
        if any(f.endswith(".rego") for f in files):
            frameworks.append("opa")
        if any(Path(f).name.startswith("Dockerfile") for f in files):
            frameworks.append("docker")
        if any(".github/workflows/" in f for f in files):
            frameworks.append("github_actions")
        if any(f.endswith((".yaml", ".yml")) and ".github/workflows/" not in f for f in files):
            frameworks.append("kubernetes")
        if any(f.endswith(".nix") for f in files):
            frameworks.append("nixos")
        if any(f.endswith((".service", ".slice", ".socket")) for f in files):
            frameworks.append("systemd")
        if any(f.endswith(".bwrap") or f.endswith(".bwrap.json") for f in files):
            frameworks.append("bubblewrap")
        if any(f.endswith(".nft") or Path(f).name == "nftables.conf" for f in files):
            frameworks.append("nftables")

        detected = bool(files)
        return SubstrateDetection(
            substrate=self.substrate_id,
            detected=detected,
            confidence=1.0 if files else 0.0,
            files=tuple(sorted(set(files))),
            frameworks=tuple(frameworks),
            signals={"policyFileCount": len(files)},
        )

    def extract_facts(
        self, repo: Path, scope: Mapping[str, Any] | None = None
    ) -> FactBundle:
        return extract_infra_facts(repo, scope)

    def extract_skeleton(
        self, repo: Path, scope: Mapping[str, Any] | None = None
    ) -> dict[str, Any]:
        return extract_infra_skeleton(repo, scope)

    def applicable_tools(self, detection: SubstrateDetection) -> frozenset[str]:
        if not detection.detected:
            return frozenset()
        return frozenset({"guard_chain_inspect"})
