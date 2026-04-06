"""Shared data models for audit-core JSON artefacts."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field


# ── environment.json ────────────────────────────────────────────────────────

@dataclass
class Optimizer:
    enabled: bool = False
    runs: int = 0


@dataclass
class TestResults:
    passed: int = 0
    failed: int = 0
    skipped: int = 0
    brokenTests: list[str] = field(default_factory=list)
    missingEnvVars: list[str] = field(default_factory=list)
    mocksCriticalDeps: bool = False


@dataclass
class Coverage:
    zeroCoverage: list[str] = field(default_factory=list)
    lowBranchCoverage: list[str] = field(default_factory=list)
    untestedPaths: list[str] = field(default_factory=list)


@dataclass
class Environment:
    framework: str = ""
    compilerVersions: list[str] = field(default_factory=list)
    optimizer: Optimizer = field(default_factory=Optimizer)
    viaIR: bool = False
    buildSuccess: bool = False
    buildWarnings: list[str] = field(default_factory=list)
    testResults: TestResults = field(default_factory=TestResults)
    coverage: Coverage = field(default_factory=Coverage)
    notes: str = ""

    def to_dict(self) -> dict:
        return asdict(self)
