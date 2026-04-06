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


# ── fingerprint.json ────────────────────────────────────────────────────────

@dataclass
class CborMetadata:
    solcVersion: str = ""
    ipfsHash: str = ""
    bzzr1Hash: str = ""
    experimental: bool = False


@dataclass
class ContractMetadataFingerprint:
    address: str = ""
    chainId: int = 0
    compilerVersion: str = ""
    evmVersion: str = ""
    optimizer: Optimizer = field(default_factory=Optimizer)
    metadataHash: str = ""
    metadataHashType: str = ""
    cbor: CborMetadata = field(default_factory=CborMetadata)
    sourcifyMatch: str = ""
    buildArtifactMatch: bool = False
    language: str = ""
    notes: str = ""


@dataclass
class DetectedSelector:
    selector: str = ""
    signatures: list[str] = field(default_factory=list)
    source: str = ""


@dataclass
class CandidateInterface:
    name: str = ""
    selectors: list[str] = field(default_factory=list)
    confidence: str = ""


@dataclass
class SelectorFingerprint:
    address: str = ""
    chainId: int = 0
    detectedSelectors: list[DetectedSelector] = field(default_factory=list)
    candidateInterfaces: list[CandidateInterface] = field(default_factory=list)
    notes: str = ""


@dataclass
class AbiEntry:
    selector: str = ""
    name: str = ""
    type: str = ""
    inputs: list[dict] = field(default_factory=list)
    outputs: list[dict] = field(default_factory=list)
    mutability: str = ""
    source: str = ""


@dataclass
class AbiFingerprint:
    address: str = ""
    chainId: int = 0
    recoveredABI: list[AbiEntry] = field(default_factory=list)
    proxyPattern: str = ""
    mutabilitySummary: dict = field(default_factory=dict)
    confidence: str = ""
    source: str = ""
    notes: str = ""


@dataclass
class FunctionBoundary:
    offset: int = 0
    selector: str = ""
    name: str = ""
    entryBlock: int = 0
    exitBlocks: list[int] = field(default_factory=list)


@dataclass
class StorageAccess:
    slot: str = ""
    offset: int = 0
    opcode: str = ""
    functionSelector: str = ""
    functionName: str = ""


@dataclass
class ExternalCall:
    opcode: str = ""
    target: str = ""
    functionSelector: str = ""
    functionName: str = ""
    withValue: bool = False


@dataclass
class CfgSummary:
    totalBlocks: int = 0
    totalEdges: int = 0
    unreachableBlocks: int = 0
    backEdges: int = 0


@dataclass
class StructuralFingerprint:
    address: str = ""
    chainId: int = 0
    cfg: CfgSummary = field(default_factory=CfgSummary)
    functionBoundaries: list[FunctionBoundary] = field(default_factory=list)
    storageAccesses: list[StorageAccess] = field(default_factory=list)
    delegatecalls: list[ExternalCall] = field(default_factory=list)
    externalCalls: list[ExternalCall] = field(default_factory=list)
    selfdestructs: int = 0
    creates: int = 0
    logCount: int = 0
    classification: str = ""
    dangerousOpcodes: list[str] = field(default_factory=list)
    confidence: str = ""
    source: str = ""
    notes: str = ""


@dataclass
class SimilarityMatch:
    address: str = ""
    chainId: int = 0
    name: str = ""
    matchType: str = ""
    similarity: float = 0.0
    source: str = ""


@dataclass
class SimilarityFingerprint:
    address: str = ""
    chainId: int = 0
    cloneOf: str = ""
    similarTo: list[SimilarityMatch] = field(default_factory=list)
    confidenceScore: float = 0.0
    bytecodeHash: str = ""
    codeSize: int = 0
    selectorOverlap: dict = field(default_factory=dict)
    classification: str = ""
    source: str = ""
    notes: str = ""


@dataclass
class Scope:
    contracts: list[str] = field(default_factory=list)
    nsloc: int = 0
    sourceContracts: int = 0
    dependencyContracts: int = 0
    testContracts: int = 0


@dataclass
class Compiler:
    versions: list[str] = field(default_factory=list)
    optimizer: Optimizer = field(default_factory=Optimizer)
    viaIR: bool = False


@dataclass
class Dependency:
    name: str = ""
    type: str = ""
    files: list[str] = field(default_factory=list)
    bugFamilies: list[str] = field(default_factory=list)


@dataclass
class TestCoverage:
    linePercent: float = 0.0
    statementPercent: float = 0.0
    branchPercent: float = 0.0
    functionPercent: float = 0.0
    zeroCoverage: list[str] = field(default_factory=list)
    lowBranchCoverage: list[str] = field(default_factory=list)


@dataclass
class TestScan:
    testCount: int = 0
    revertTestCount: int = 0
    invariantTestCount: int = 0
    forkTestCount: int = 0
    testActors: list[str] = field(default_factory=list)
    categoriesTested: list[str] = field(default_factory=list)
    adversarialTestsExist: bool = False
    testCoverage: TestCoverage = field(default_factory=TestCoverage)
    untestedPaths: list[str] = field(default_factory=list)


@dataclass
class Fingerprint:
    protocol: str = ""
    category: str = ""
    chains: list[str] = field(default_factory=list)
    scope: Scope = field(default_factory=Scope)
    compiler: Compiler = field(default_factory=Compiler)
    upgradeModel: str = ""
    ercsDetected: list[str] = field(default_factory=list)
    assemblyUsed: bool = False
    dependencies: list[Dependency] = field(default_factory=list)
    testScan: TestScan = field(default_factory=TestScan)
    metadataFingerprints: list[ContractMetadataFingerprint] = field(
        default_factory=list
    )
    selectorFingerprints: list[SelectorFingerprint] = field(
        default_factory=list
    )
    abiFingerprints: list[AbiFingerprint] = field(
        default_factory=list
    )
    structuralFingerprints: list[StructuralFingerprint] = field(
        default_factory=list
    )
    similarityFingerprints: list[SimilarityFingerprint] = field(
        default_factory=list
    )
    compositionModel: str = ""
    unusualPatterns: list[str] = field(default_factory=list)
    specialistModule: str = ""
    notes: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


# ── actors.json ─────────────────────────────────────────────────────────────

@dataclass
class Actor:
    name: str = ""
    trustLevel: str = ""
    powers: list[str] = field(default_factory=list)
    instant: bool = False
    timelocked: bool = False
    timelockDelay: str = ""
    type: str = ""


@dataclass
class Actors:
    actors: list[Actor] = field(default_factory=list)
    trustBoundaries: list[str] = field(default_factory=list)
    authModel: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


# ── value-flow.json ─────────────────────────────────────────────────────────

@dataclass
class TokenSurface:
    erc20s: list[str] = field(default_factory=list)
    feeOnTransfer: bool = False
    rebasing: bool = False
    erc721: bool = False
    erc1155: bool = False
    erc4626: bool = False
    nativeEth: bool = False
    approvalPattern: str = ""


@dataclass
class MevExposure:
    sandwichTargets: list[str] = field(default_factory=list)
    frontrunTargets: list[str] = field(default_factory=list)
    backrunTargets: list[str] = field(default_factory=list)
    sequencerRisk: bool = False
    slippageProtection: str = ""


@dataclass
class RoundingStrategy:
    direction: str = ""
    sensitivePaths: list[str] = field(default_factory=list)
    consistent: bool = True


@dataclass
class EconomicParams:
    feeRates: list[str] = field(default_factory=list)
    thresholds: list[str] = field(default_factory=list)
    caps: list[str] = field(default_factory=list)
    hardcodedConstants: list[str] = field(default_factory=list)
    magicNumbers: list[str] = field(default_factory=list)


@dataclass
class ValueCustody:
    direct: list[str] = field(default_factory=list)
    external: list[str] = field(default_factory=list)
    accountingOnly: list[str] = field(default_factory=list)


@dataclass
class ValueFlow:
    valueCustody: ValueCustody = field(default_factory=ValueCustody)
    feeExtractionPoints: list[str] = field(default_factory=list)
    accountingModel: str = ""
    tokenSurface: TokenSurface = field(default_factory=TokenSurface)
    mevExposure: MevExposure = field(default_factory=MevExposure)
    roundingStrategy: RoundingStrategy = field(default_factory=RoundingStrategy)
    economicParams: EconomicParams = field(default_factory=EconomicParams)

    def to_dict(self) -> dict:
        return asdict(self)


# ── attack-surface.json ────────────────────────────────────────────────────

@dataclass
class AsyncBoundary:
    pattern: str = ""
    files: list[str] = field(default_factory=list)


@dataclass
class LifecycleState:
    state: str = ""
    entryFunctions: list[str] = field(default_factory=list)
    exitFunctions: list[str] = field(default_factory=list)


@dataclass
class TimingDependency:
    pattern: str = ""
    files: list[str] = field(default_factory=list)


@dataclass
class ErrorHandlingIssue:
    pattern: str = ""
    files: list[str] = field(default_factory=list)


@dataclass
class EncodingRisk:
    pattern: str = ""
    files: list[str] = field(default_factory=list)


@dataclass
class AttackSurfaceEntry:
    target: str = ""
    priority: str = ""
    rationale: str = ""


@dataclass
class CoverageBranchEntry:
    contract: str = ""
    statement: float = 0.0
    branch: float = 0.0


@dataclass
class CoverageAnalysis:
    zeroCoverage: list[str] = field(default_factory=list)
    lowBranchCoverage: list[CoverageBranchEntry] = field(default_factory=list)
    untestedCriticalPaths: list[str] = field(default_factory=list)
    untestedPrivilegedFunctions: list[str] = field(default_factory=list)
    adversarialTestsExist: bool = False


@dataclass
class AttackSurface:
    dependencies: list[Dependency] = field(default_factory=list)
    asyncBoundaries: list[AsyncBoundary] = field(default_factory=list)
    lifecycle: list[LifecycleState] = field(default_factory=list)
    timingDeps: list[TimingDependency] = field(default_factory=list)
    invariants: list[str] = field(default_factory=list)
    errorHandling: list[ErrorHandlingIssue] = field(default_factory=list)
    encodingRisks: list[EncodingRisk] = field(default_factory=list)
    attackSurface: list[AttackSurfaceEntry] = field(default_factory=list)
    testCoverage: CoverageAnalysis = field(default_factory=CoverageAnalysis)
    questionsAnswered: int = 0
    gaps: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


# ── visualizations.json ────────────────────────────────────────────────────

@dataclass
class VisualizationEntry:
    tool: str = ""
    scope: str = ""
    format: str = ""
    path: str = ""


@dataclass
class StorageMapEntry:
    tool: str = ""
    contract: str = ""
    format: str = ""
    path: str = ""
    upgradeBaseline: bool = False


@dataclass
class CfgEntry:
    tool: str = ""
    address: str = ""
    format: str = ""
    path: str = ""


@dataclass
class DecompilationEntry:
    tool: str = ""
    address: str = ""
    format: str = ""
    path: str = ""


@dataclass
class Visualizations:
    callGraphs: list[VisualizationEntry] = field(default_factory=list)
    inheritanceGraphs: list[VisualizationEntry] = field(default_factory=list)
    sequenceDiagrams: list[VisualizationEntry] = field(default_factory=list)
    storageMaps: list[StorageMapEntry] = field(default_factory=list)
    cfgs: list[CfgEntry] = field(default_factory=list)
    decompilations: list[DecompilationEntry] = field(default_factory=list)
    notes: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


# ── threat-model.json ──────────────────────────────────────────────────────

@dataclass
class TrustBoundary:
    name: str = ""
    crossingData: str = ""
    validation: str = ""
    assumptions: list[str] = field(default_factory=list)
    riskLevel: str = ""


@dataclass
class EnvironmentAssumption:
    assumption: str = ""
    enforcedInCode: bool = False
    enforcementLocation: str = ""
    breakageConsequence: str = ""


@dataclass
class RiskCluster:
    name: str = ""
    description: str = ""
    risks: list[str] = field(default_factory=list)
    relatedBoundaries: list[str] = field(default_factory=list)


@dataclass
class BugClass:
    bugClass: str = ""
    rationale: str = ""


@dataclass
class ReviewQueueEntry:
    priority: int = 0
    entryPoint: str = ""
    callChain: list[str] = field(default_factory=list)
    stateVarsReadWritten: list[str] = field(default_factory=list)
    externalCalls: list[str] = field(default_factory=list)
    accessControl: str = ""
    crossFunctionDeps: list[str] = field(default_factory=list)


@dataclass
class TraceSpec:
    flow: str = ""
    entry: str = ""
    auth: str = ""
    calls: list[str] = field(default_factory=list)
    stateChanges: list[str] = field(default_factory=list)
    externalCalls: list[str] = field(default_factory=list)
    risks: list[str] = field(default_factory=list)


@dataclass
class FlowSpec:
    flow: str = ""
    preconditions: list[str] = field(default_factory=list)
    stateTransitions: list[str] = field(default_factory=list)
    postconditions: list[str] = field(default_factory=list)
    events: list[str] = field(default_factory=list)
    assetMovements: list[str] = field(default_factory=list)
    actorPermissions: list[str] = field(default_factory=list)
    edgeCases: list[str] = field(default_factory=list)


@dataclass
class SpecDriftFinding:
    layer: str = ""
    expected: str = ""
    actual: str = ""
    severity: str = ""


@dataclass
class PrivilegeMatrixEntry:
    actor: str = ""
    function: str = ""
    instant: bool = False
    timelocked: bool = False
    canSteal: bool = False
    canFreeze: bool = False
    canBrick: bool = False


@dataclass
class Hypothesis:
    hypothesis: str = ""
    riskCluster: str = ""
    testStrategy: str = ""


@dataclass
class ThreatModel:
    protocol: str = ""
    date: str = ""
    auditor: str = ""
    trustBoundaries: list[TrustBoundary] = field(default_factory=list)
    environmentAssumptions: list[EnvironmentAssumption] = field(default_factory=list)
    riskClusters: list[RiskCluster] = field(default_factory=list)
    topBugClasses: list[BugClass] = field(default_factory=list)
    reviewQueue: list[ReviewQueueEntry] = field(default_factory=list)
    traceSpecs: list[TraceSpec] = field(default_factory=list)
    flowSpecs: list[FlowSpec] = field(default_factory=list)
    specDriftFindings: list[SpecDriftFinding] = field(default_factory=list)
    privilegeMatrix: list[PrivilegeMatrixEntry] = field(default_factory=list)
    hypotheses: list[Hypothesis] = field(default_factory=list)
    notes: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


# ── invariants.json ────────────────────────────────────────────────────────

@dataclass
class InvariantEntry:
    id: str = ""
    description: str = ""
    category: str = ""
    related: list[str] = field(default_factory=list)


@dataclass
class Invariants:
    accounting: list[InvariantEntry] = field(default_factory=list)
    authorization: list[InvariantEntry] = field(default_factory=list)
    lifecycle: list[InvariantEntry] = field(default_factory=list)
    economic: list[InvariantEntry] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)
