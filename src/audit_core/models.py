"""Shared data models for audit-core JSON artefacts."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field


class _Artefact:
    """Mixin: dataclasses inherit a standard asdict-based to_dict()."""

    def to_dict(self) -> dict:
        d = asdict(self)  # type: ignore[call-overload]
        # A record carries a ``jev`` object only beside a typed-model answer
        # (audit_core.jev). An empty one is dropped, so a run without
        # TYPESAFE_API_KEY writes the same bytes it wrote before the model
        # existed. (#3711)
        return _strip_empty_jev(d)


def _strip_empty_jev(obj):
    if isinstance(obj, dict):
        return {k: _strip_empty_jev(v) for k, v in obj.items() if not (k == "jev" and not v)}
    if isinstance(obj, list):
        return [_strip_empty_jev(v) for v in obj]
    return obj


# ── Degradation provenance (cross-phase) ───────────────────────────────────
# "empty ≠ clean" made a first-class guarantee (#1290). Distinct from the
# Phase 0.2 *code* Provenance model (commit/submodules/vendored deps): this
# records what actually *ran* to produce an artefact, so a downstream consumer
# can tell "the scanner found nothing" apart from "the scanner never ran".


@dataclass
class ToolRun:
    """One tool the runner attempted for an artefact."""

    name: str = ""
    version: str = ""
    ok: bool = False


@dataclass
class RunProvenance(_Artefact):
    """Degradation provenance stamped on an artefact.

    ``completeness`` is the fraction of attempted+skipped tools that ran and
    succeeded (0..1); ``degraded`` is True whenever any tool was skipped or a
    run tool failed. Populated centrally from ``which()``/``skip_tools``.
    """

    toolsRun: list[ToolRun] = field(default_factory=list)
    toolsSkipped: list[str] = field(default_factory=list)
    degraded: bool = False
    completeness: float = 1.0
    generatedAt: str = ""


# ── Phase 0 — scope.json ───────────────────────────────────────────────────


@dataclass
class EngagementMeta:
    client: str = ""
    type: str = ""
    platform: str = ""
    startDate: str = ""
    endDate: str = ""


@dataclass
class TargetRepo:
    repository: str = ""
    commit: str = ""
    branch: str = ""
    framework: str = ""
    #: The directory that holds the build config, relative to the repo root;
    #: ``""`` when they are the same directory. A monorepo or a contest snapshot
    #: (``repo/contracts/hardhat.config.ts``) puts the project one level down,
    #: and every phase that re-derived it from the repo root instead got
    #: framework="" and 0 dependencies while `inScope` looked complete. Recorded
    #: once here so later phases resolve the build against it. (#3406)
    projectRoot: str = ""


@dataclass
class ChainEntry:
    name: str = ""
    chainId: int = 0
    addresses: dict = field(default_factory=dict)
    # Five phase modules (p0 provenance_check / deployment_enumeration, p1
    # abi_fingerprint / selector_fingerprint, p5 automated_test_prep) read
    # `scope.chains[].rpcUrl` as a raw dict key, but a scope.json round-tripped
    # through this dataclass silently dropped it — which made the on-chain
    # bytecode paths dead for exactly the engagements that configured an RPC.
    # (#2871)
    rpcUrl: str = ""


@dataclass
class ScopeActor:
    name: str = ""
    trustLevel: str = ""
    powers: list[str] = field(default_factory=list)
    #: The p1 actor trust answer this ``trustLevel`` was seeded from (#3795).
    #: Empty, and so absent, when the model is off or the auditor set it.
    jev: dict = field(default_factory=dict)


@dataclass
class ScopeDependency:
    name: str = ""
    version: str = ""
    type: str = ""


@dataclass
class PreviousAuditEntry:
    auditor: str = ""
    date: str = ""
    url: str = ""
    reportPath: str = ""
    #: Typed-model provenance: is this an audit report, and which firm (#3732,
    #: #3736). Empty, and so absent, when the model is off.
    jev: dict = field(default_factory=dict)


@dataclass
class KnownIssueEntry:
    id: str = ""
    title: str = ""
    severity: str = ""
    status: str = ""  # acknowledged | fixed | wontfix | mitigated
    source: str = ""  # file path or URL where the issue was documented
    note: str = ""
    #: Typed-model provenance: the known-issue Noul (#3745), or the severity and
    #: status Choices of a prior-report row (#3739). Empty when the model is off.
    jev: dict = field(default_factory=dict)


@dataclass
class EngagementSource:
    """Where the engagement came from — the entry point of an audit.

    An audit often begins from a bug-bounty / contest *competition page*
    (Cantina, Code4rena, Sherlock, Immunefi, CodeHawks) rather than a repo you
    already have in hand. This records that competition link and, once resolved,
    the GitHub repository it points at — so scope.json carries the provenance of
    *how* the target was found. ``repositoryUrl`` stays empty until the repo link
    is available ("get the competition link, then, if available, the repo link").
    """

    competitionUrl: str = ""   # the bounty/contest page URL (the entry point)
    # cantina | code4rena | sherlock | immunefi | codehawks | hackenproof | ""
    platform: str = ""
    repositoryUrl: str = ""    # GitHub repo link resolved from the page (if any)


@dataclass
class ScopeArtefact(_Artefact):
    engagement: EngagementMeta = field(default_factory=EngagementMeta)
    source: EngagementSource = field(default_factory=EngagementSource)
    target: TargetRepo = field(default_factory=TargetRepo)
    inScope: list[str] = field(default_factory=list)
    outOfScope: list[str] = field(default_factory=list)
    chains: list[ChainEntry] = field(default_factory=list)
    actors: list[ScopeActor] = field(default_factory=list)
    dependencies: list[ScopeDependency] = field(default_factory=list)
    upgradeModel: str = ""
    #: What the pattern scan can honestly claim: ``detected`` (``upgradeModel``
    #: names the families found), ``none-found`` (files were scanned and no
    #: upgrade surface matched), or ``unknown`` (there was nothing to scan).
    #: An empty ``upgradeModel`` used to carry all three meanings at once, and
    #: every consumer read it as the strongest — "not upgradeable" — which is
    #: the one claim a pattern scan is not entitled to make. (#3412)
    upgradeSurface: str = ""
    severityRubric: str = ""
    previousAudits: list[PreviousAuditEntry] = field(default_factory=list)
    knownIssues: list[KnownIssueEntry] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=list)
    # Populated by a diff-aware run (--since/--until): records the base/head refs
    # and the changed files that inScope was narrowed to. Empty for a full audit.
    diffScope: dict = field(default_factory=dict)
    # Degradation provenance for the recon itself: "empty ≠ clean". Without
    # these, a scope recon that never ran git (no `.git`, `skip_tools`, no git
    # binary) emitted a scope.json byte-identical to one where git ran and the
    # client had pinned nothing — the only signal was a stderr line that dies
    # with the process. Every downstream consumer of `target.commit` (the
    # blocking "locked commit" readiness gate, the client sign-off record, the
    # report header) then reads UNKNOWN as "no commit pinned". ``degraded`` is
    # True and ``completeness`` < 1.0 whenever a recon input could not be
    # collected, with ``notes`` carrying the reason — mirroring the sibling
    # Provenance / RunProvenance triple, and surfacing in scope.md for free via
    # `_render_scope`'s `_notes(d)`. (#2985)
    degraded: bool = False
    completeness: float = 1.0
    notes: str = ""
    #: Typed-model provenance (``audit_core.jev``): the per-file in-scope answer
    #: (#3730), the per-family upgrade answer (#3726), the seeded assumptions
    #: (#3795), each with its decision id and the heuristic value it sits
    #: beside. Empty, and so absent from scope.json, when the model is off.
    jev: dict = field(default_factory=dict)


# ── Phase 0M — targets.json (multi-target / monorepo engagement) ───────────
#
# A single engagement that spans several contract sets (a monorepo of protocols)
# or the same protocol deployed across several chains. Each ``EngagementTarget``
# carries its own scope/commit/chain; ``crossTarget`` folds them into an explicit
# cross-target / cross-chain view (divergent deployments, shared-dependency
# drift, bridge assumptions) and ``rollup`` is the engagement-wide summary. (#1303)


@dataclass
class EngagementTarget:
    """One audit target (contract set / deployment) within an engagement."""

    id: str = ""            # stable slug, unique within the engagement
    name: str = ""          # human label
    repository: str = ""
    commit: str = ""
    branch: str = ""
    framework: str = ""
    inScope: list[str] = field(default_factory=list)
    chains: list[ChainEntry] = field(default_factory=list)
    dependencies: list[ScopeDependency] = field(default_factory=list)


@dataclass
class SharedDependencyDrift:
    """A dependency used by >1 target whose pinned version diverges across them."""

    name: str = ""
    type: str = ""                                       # npm | cargo | submodule …
    versions: list[str] = field(default_factory=list)    # distinct versions seen
    targets: list[str] = field(default_factory=list)     # target ids that use it
    drift: bool = False                                  # True when >1 distinct version


@dataclass
class DivergentDeployment:
    """The same chain deployed by >1 target — a cross-chain divergence surface."""

    chain: str = ""
    chainId: int = 0
    targets: list[str] = field(default_factory=list)     # target ids on this chain
    divergentAddresses: bool = False                     # differing addresses across targets
    note: str = ""


@dataclass
class CrossTargetAnalysis:
    """Explicit cross-target / cross-chain view over all targets."""

    sharedChains: list[str] = field(default_factory=list)
    divergentDeployments: list[DivergentDeployment] = field(default_factory=list)
    sharedDependencyDrift: list[SharedDependencyDrift] = field(default_factory=list)
    bridgeAssumptions: list[str] = field(default_factory=list)
    notes: str = ""


@dataclass
class TargetsRollup:
    """Engagement-wide summary across every target."""

    targetCount: int = 0
    chainCount: int = 0
    chains: list[str] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)


@dataclass
class TargetsArtefact(_Artefact):
    engagement: EngagementMeta = field(default_factory=EngagementMeta)
    targets: list[EngagementTarget] = field(default_factory=list)
    crossTarget: CrossTargetAnalysis = field(default_factory=CrossTargetAnalysis)
    rollup: TargetsRollup = field(default_factory=TargetsRollup)


# ── Phase 0B — scope-conflicts.json (semi-automated) ───────────────────────


@dataclass
class ScopeConflict:
    referencedFile: str = ""
    referencedBy: list[str] = field(default_factory=list)
    # out-of-scope-referenced | boundary-suggestion
    kind: str = ""
    suggestion: str = ""
    note: str = ""


@dataclass
class DependencyScopeReconciliation:
    name: str = ""
    path: str = ""
    type: str = ""  # vendored | submodule | npm | cargo
    currentScope: str = ""  # in-scope | out-of-scope | unlisted
    recommendation: str = ""  # include | exclude | review
    reason: str = ""
    #: Typed-model provenance: the include / exclude / review Choice and its
    #: reason label (#3781). Empty, and so absent, when the model is off.
    jev: dict = field(default_factory=dict)


@dataclass
class ScopeConflicts(_Artefact):
    outOfScopeReferenced: list[ScopeConflict] = field(default_factory=list)
    dependencyReconciliation: list[DependencyScopeReconciliation] = field(
        default_factory=list,
    )
    boundarySuggestions: list[ScopeConflict] = field(default_factory=list)
    notes: str = ""


# ── Phase 0C — scope-signoff.json (manual) ─────────────────────────────────


@dataclass
class OutOfScopeAck:
    item: str = ""
    reason: str = ""
    assumption: str = ""


@dataclass
class ScopeSignoff(_Artefact):
    client: str = ""
    auditor: str = ""
    date: str = ""
    commit: str = ""
    agreedInScope: list[str] = field(default_factory=list)
    outOfScopeAcknowledgements: list[OutOfScopeAck] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=list)
    signed: bool = False


# ── Phase 0 — provenance.json ──────────────────────────────────────────────


@dataclass
class SubmoduleEntry:
    path: str = ""
    pinnedTo: str = ""
    verified: bool = False


@dataclass
class VendoredDep:
    path: str = ""
    locallyModified: bool = False
    diffSummary: str | None = None
    #: Typed-model advisory: does the diff change a security property of the
    #: library (#3772)? Never replaces ``locallyModified``, which is measured.
    #: Empty, and so absent, when the model is off.
    jev: dict = field(default_factory=dict)


@dataclass
class Provenance(_Artefact):
    commit: str = ""
    commitVerified: bool = False
    # Three-state provenance of the commit check, distinct from the boolean
    # commitVerified (True only on a genuine match against a client-pinned
    # commit): "verified" | "unverified" | "not-checked". Defaults to
    # "not-checked" — nothing was checked until proven otherwise, mirroring the
    # safe-default the build/bytecode fields already follow. (#1750)
    commitVerificationStatus: str = "not-checked"
    submodules: list[SubmoduleEntry] = field(default_factory=list)
    vendoredDeps: list[VendoredDep] = field(default_factory=list)
    generatedFiles: list[str] = field(default_factory=list)
    buildReproducible: bool = False
    #: Why the build verdict is what it is, distinct from the boolean the same
    #: way ``deployedBytecodeStatus`` is: "compiles" | "failed" | "not-attempted"
    #: | "not-verified". `buildReproducible: false` on a target whose
    #: dependencies were simply never installed read to a reviewer, and into the
    #: report, as "the pinned source does not build" — a real integrity signal
    #: it is not. "Dependencies are not installed" and "the pinned source does
    #: not compile" are different facts with opposite implications, and one
    #: boolean plus one unattributed note conflated them. Defaults to
    #: "not-verified", the safe default the sibling fields follow. (#3553)
    buildStatus: str = "not-verified"
    deployedBytecodeMatch: bool = False
    # Four-state provenance of the bytecode check, distinct from the boolean
    # (True only after a real byte-level diff agreed): "matched" | "mismatch" |
    # "not-compared" | "not-deployed". The boolean alone collapsed a genuine
    # supply-chain mismatch, a comparison that could not be performed and a
    # source-only audit into one indistinguishable `false` — and until #3395 the
    # check could not return True at all, so `false` meant nothing. Defaults to
    # "not-deployed": nothing was compared until proven otherwise, the same safe
    # default commitVerificationStatus follows. (#1670, #3395)
    deployedBytecodeStatus: str = "not-deployed"
    # Degradation provenance for the git-based checks (commit / submodules /
    # vendored deps): "empty ≠ clean". ``degraded`` is True and
    # ``completeness`` < 1.0 whenever git was unavailable or a git command could
    # not complete, so an empty result is read as UNKNOWN, not verified-clean.
    # Mirrors the sibling RunProvenance degraded/completeness fields. (#1750)
    degraded: bool = False
    completeness: float = 1.0
    notes: str = ""


# ── Phase 0 — target-profile.json ──────────────────────────────────────────


@dataclass
class SelectionCriteria:
    zkOrMathHeavy: bool = False
    prizePool: int = 0
    durationDays: int = 0
    previousAuditsAvailable: bool = False
    forkedFromKnown: str = ""
    scannerAlignment: str = ""


@dataclass
class TargetProfile(_Artefact):
    protocolType: str = ""
    priorityObjectives: list[str] = field(default_factory=list)
    selection: SelectionCriteria = field(default_factory=SelectionCriteria)
    competitiveEdge: list[str] = field(default_factory=list)
    #: Why ``priorityObjectives`` is empty, when it is. An empty list reads to
    #: every consumer as "this target has no priority objectives", which is never
    #: true — it means the protocol type was not detected, or was not in the
    #: taxonomy. Recording the reason is what makes "empty" distinguishable from
    #: "unknown", the same way ``Invariants.coverageLimitation`` does. (#3407)
    coverageLimitation: str = ""
    notes: str = ""
    #: Typed-model provenance: the protocol-type Choice (#3751) and the
    #: per-contract zk / math Noul (#3756), each beside the regex value.
    #: Empty, and so absent, when the model is off.
    jev: dict = field(default_factory=dict)


# ── Phase 0.5 — effort-estimate.json ───────────────────────────────────────


@dataclass
class EffortSegment:
    name: str = ""
    nsloc: int = 0
    # trivial | standard | complex | very-complex
    complexityTier: str = "standard"
    multiplier: float = 1.0
    auditorDays: float = 0.0
    # signals that drove the multiplier (e.g. "inline-assembly", "cross-chain")
    factors: list[str] = field(default_factory=list)
    #: Typed-model provenance: the complexity Score (#3768) beside the keyword
    #: tier and multiplier. Empty, and so absent, when the model is off.
    jev: dict = field(default_factory=dict)


@dataclass
class EffortEstimate(_Artefact):
    nslocTotal: int = 0
    nslocSource: str = ""  # pre-scan | fingerprint
    segments: list[EffortSegment] = field(default_factory=list)
    baselineNslocPerDay: int = 500
    reviewDaysTotal: float = 0.0  # pure review, sum of segment review-days
    overheadFraction: float = 0.35  # report/PoC/QA/client-Q&A slack (docs §5.4)
    auditors: int = 1
    # parallel efficiency (docs §5.4): 1.0 solo, 0.85 for 2, 0.75 for 3+
    parallelEfficiency: float = 1.0
    auditorDaysTotal: float = 0.0  # review × (1 + overhead)
    calendarDaysNeeded: float = 0.0  # auditorDaysTotal / (auditors × parallelEff)
    windowDays: int = 0  # INCLUSIVE calendar days from engagement start/end (#3032)
    windowBusinessDays: int = 0  # weekdays in the engagement window (docs §5.4)
    usableCapacityDays: float = 0.0  # windowBusinessDays × 0.80 (20% slack)
    coverageGate: str = "unknown"  # pass | fail | unknown
    levers: list[str] = field(default_factory=list)
    notes: str = ""


# ── Phase 0.6 — deployment-set.json ────────────────────────────────────────


@dataclass
class ContractInstance:
    address: str = ""
    chain: str = ""
    # singleton | proxy | implementation | factory | beacon | diamond | clone
    kind: str = "unknown"
    # deploy-script | broadcast | deployments-json | onchain | intake
    source: str = ""
    label: str = ""
    # Whether this instance's storage is per-instance-independent — the default
    # for a cross-chain deployment, where each chain's contract keeps its own
    # storage and cross-instance consistency must be maintained by messaging, not
    # shared state. The cross-instance invariants (#1977) reason over this: a
    # conservation invariant sums an independent-storage field across instances.
    storageIndependent: bool = True
    #: Typed-model provenance of an offline ``kind`` pre-classification
    #: (#3776). Only ever written where no on-chain probe measured the address,
    #: and the RPC lead stays. Empty, and so absent, when the model is off.
    jev: dict = field(default_factory=dict)


@dataclass
class ProxyImplPair:
    proxy: str = ""
    implementation: str = ""
    chain: str = ""
    # erc1967 | transparent | uups | beacon | minimal-proxy | diamond
    proxyType: str = ""
    source: str = ""


@dataclass
class FactoryEntry:
    address: str = ""
    chain: str = ""
    childEvent: str = ""  # e.g. InstanceDeployed(address)
    childCount: int = -1  # -1 = not enumerated (offline / no RPC)
    source: str = ""


@dataclass
class DeploymentChain:
    name: str = ""
    chainId: int = 0
    instances: list[ContractInstance] = field(default_factory=list)


@dataclass
class DiscoveredChain:
    """An UNDECLARED chain where a declared/seed address has live bytecode.

    Produced by same-address cross-chain probing (doc 0.6 step 1): the phase's
    headline "missing chain" defense — a contract the client never listed in
    scope but which exists on-chain on another chain.
    """

    chain: str = ""  # canonical chain name (registry) or numeric id string
    chainId: int = 0
    address: str = ""
    source: str = ""  # onchain-crosschain


@dataclass
class SameAddressGroup:
    """One address that lives on ≥2 chains — the CREATE2/deterministic-deploy map.

    A protocol deployed at the same address on N chains is one logical contract
    with N independent storages; this is the substrate for same-address signature
    replay (Coinbase H-01) and for the cross-instance invariants (#1977). Built
    deterministically by grouping the enumerated instances (+ same-address probe
    hits) by address across chains.
    """

    address: str = ""
    chains: list[str] = field(default_factory=list)
    kind: str = "unknown"
    # A same-address multi-chain deployment is almost always CREATE2/deterministic.
    likelyCreate2: bool = True


@dataclass
class DeploymentSet(_Artefact):
    chains: list[DeploymentChain] = field(default_factory=list)
    proxyImplementationPairs: list[ProxyImplPair] = field(default_factory=list)
    factories: list[FactoryEntry] = field(default_factory=list)
    # addresses/patterns found but not fully classified (need on-chain lookup)
    unresolved: list[str] = field(default_factory=list)
    onchainProbed: bool = False
    notes: str = ""
    # Same-address cross-chain probing results — declared/seed addresses found
    # live on chains NOT declared in scope (doc 0.6 step 1). Default empty;
    # populated only by an on-chain probe with per-chain RPCs. (#891)
    discoveredChains: list[DiscoveredChain] = field(default_factory=list)
    # Factory-/beacon-/diamond-child instances enumerated on-chain
    # (doc 0.6 steps 4–5): beacon implementations, factory-spawned instances,
    # diamond facets. Default empty; populated only by an on-chain probe. (#891)
    enumeratedChildren: list[ContractInstance] = field(default_factory=list)
    # Same-address → chains map: each address that appears on ≥2 chains, grouping
    # the per-chain instances into one logical multi-instance contract. The
    # cross-chain world model (#1977) reasons over this and the message catalog.
    sameAddressMap: list[SameAddressGroup] = field(default_factory=list)


# ── Phase 0.7 — sbom.json ──────────────────────────────────────────────────


@dataclass
class DependencyPin:
    name: str = ""
    version: str = ""  # exact version or commit SHA
    source: str = ""  # npm | yarn | pnpm | submodule | soldeer | vendored
    integrity: str = ""
    resolvedPath: str = ""  # concrete path for remapped/vendored deps


@dataclass
class Remapping:
    prefix: str = ""  # @openzeppelin/
    target: str = ""  # lib/openzeppelin-contracts/contracts/
    resolvesToSubmodule: bool = False


@dataclass
class UnpinnedDep:
    name: str = ""
    declared: str = ""  # ^5.0.0 / branch name / (none)
    # caret-range | tilde-range | branch-submodule | no-lockfile | wildcard
    reason: str = ""
    source: str = ""


@dataclass
class AdvisoryMatch:
    dependency: str = ""
    version: str = ""
    advisory: str = ""
    severity: str = ""
    note: str = ""


@dataclass
class Sbom(_Artefact):
    lockfiles: list[str] = field(default_factory=list)
    remappings: list[Remapping] = field(default_factory=list)
    directDependencies: list[DependencyPin] = field(default_factory=list)
    transitiveDependencies: list[DependencyPin] = field(default_factory=list)
    submodules: list[DependencyPin] = field(default_factory=list)
    compiler: str = ""  # pinned solc version, if resolvable
    compilerPinned: bool = False
    #: Every distinct compiler across a workspace, as ``["projects/a: 0.8.7"]``.
    #: A monorepo has one per sub-project (0.8.7 / 0.8.7 / 0.8.6 on one target),
    #: and a single ``compiler`` string cannot say that. Known-bug and PUSH0
    #: cross-referencing runs over ALL of them, since the whole point of the
    #: check is that a target pinned to a buggy solc must not pass silently.
    #: Empty on a single-project layout, where ``compiler`` says it all. (#3549)
    compilersByProject: list[str] = field(default_factory=list)
    #: The project roots the SBOM actually read. Empty means the repo root, and
    #: a probe that found nothing says so rather than reporting no dependencies.
    projectsScanned: list[str] = field(default_factory=list)
    compilerKnownBugs: list[str] = field(default_factory=list)
    unpinned: list[UnpinnedDep] = field(default_factory=list)
    advisoriesMatched: list[AdvisoryMatch] = field(default_factory=list)
    notes: str = ""


# ── Phase 0.8 — engagement-terms.json ──────────────────────────────────────


@dataclass
class NdaTerms:
    signed: bool = False
    effectiveDate: str = ""
    term: str = ""
    coversSubcontractors: bool = False
    retention: str = ""  # none | anon | full


@dataclass
class DisclosureTerms:
    policy: str = ""  # coordinated | immediate | embargoed
    embargoDays: int = 0
    publicationRights: str = ""  # auditor | client | mutual
    securityContact: str = ""


@dataclass
class SafeHarborTerms:
    exists: bool = False
    reference: str = ""
    scopeMatchesEngagement: bool = False


@dataclass
class TestingPermissions:
    mainnetWritesPermitted: bool = False
    testnetPermitted: bool = False
    forkTestingOnly: bool = False
    liveExploitReproduction: bool = False
    rateLimitClause: str = ""


@dataclass
class InfraAccess:
    archiveRpc: bool = False
    explorerApiKey: bool = False
    repoAccess: str = ""  # read | write
    privilegedTestnetKeys: bool = False
    outOfBandChannel: str = ""


@dataclass
class EngagementTerms(_Artefact):
    nda: NdaTerms = field(default_factory=NdaTerms)
    #: Whether an NDA is part of *this* engagement's shape. Defaults True (the
    #: private-client case, where an unsigned NDA is a real blocker), and is
    #: set False for a public program — a bug bounty or an audit contest has no
    #: NDA by construction. The RoE gate used to require a signed NDA of every
    #: engagement, so `roeGate` could never return "pass" for the whole public
    #: class, and intake's "RoE gate" blocker told the operator not to start the
    #: clock on an engagement that was legitimately ready. `nda.signed` stays
    #: false when this is false: the waiver is recorded, not papered over.
    #: (#3697)
    ndaRequired: bool = True
    disclosure: DisclosureTerms = field(default_factory=DisclosureTerms)
    safeHarbor: SafeHarborTerms = field(default_factory=SafeHarborTerms)
    testing: TestingPermissions = field(default_factory=TestingPermissions)
    infraAccess: InfraAccess = field(default_factory=InfraAccess)
    authorizedContacts: list[str] = field(default_factory=list)
    escalationPath: str = ""
    signedBeforeTechnicalWork: bool = False
    roeGate: str = "fail"  # pass | fail
    blockingGaps: list[str] = field(default_factory=list)
    notes: str = ""


# ── Phase 0.9 — intake.json ────────────────────────────────────────────────


@dataclass
class ReadinessItem:
    item: str = ""
    passed: bool = False
    blocking: bool = False
    detail: str = ""
    #: Typed-model provenance for the three document checks (#3786): the
    #: per-document answers and the name/regex verdict as heuristicValue.
    #: Empty, and so absent, when the model is off.
    jev: dict = field(default_factory=dict)


@dataclass
class DocumentationReadiness:
    items: list[ReadinessItem] = field(default_factory=list)
    gate: str = "fail"  # pass | fail
    blockingGaps: list[str] = field(default_factory=list)


@dataclass
class Intake(_Artefact):
    questionnaire: dict = field(default_factory=dict)
    documentationReadiness: DocumentationReadiness = field(
        default_factory=DocumentationReadiness,
    )
    notes: str = ""


# ── Phase 0.10 — rule-equivalence.json (backend equivalence harness, #2078) ──
#
# ADR-001 keeps the ``.dl`` rulesets as the single source of truth and treats
# Soufflé as an optional accelerator "with an equivalence-test harness so the two
# backends provably agree". `logic/equivalence.py` is that harness, and it had
# zero consumers: nothing in the pipeline ever asked whether the engine the
# declarative detectors run on still computes what the goldens say. That is a
# pre-flight question — it is about audit-core's own toolchain, not about the
# target — so it belongs beside the other Phase-0 readiness checks. (#3367)


@dataclass
class RulePackCheck:
    """One packaged rule unit, run through the backends."""

    pack: str = ""
    #: The shipped ruleset this unit exercises (``negative_space``,
    #: ``solql_stdlib``), or empty for a synthetic unit that tests the engine
    #: itself rather than a ruleset the pipeline runs.
    ruleset: str = ""
    outputs: list[str] = field(default_factory=list)
    matchesGolden: bool = False
    backendsAgree: bool = False
    #: ``logos+souffle`` or ``logos`` for the engines this one was compared with,
    #: ``python-only`` when Logos is absent and only the golden was checked.
    comparedBackend: str = ""
    skippedReason: str = ""
    derivedCount: int = 0
    #: Per-output disagreement detail, e.g. ``reach: +2 unexpected, -1 missing``.
    #: A bare ``matchesGolden: false`` says a rule broke without saying how.
    mismatches: list[str] = field(default_factory=list)


@dataclass
class RuleEquivalence(_Artefact):
    """Pure-Python vs Soufflé equivalence over the packaged rule units (#2078).

    The pure-Python engine is mandatory, so the golden arm always runs. Soufflé
    and the Logos engine are compared by Logos: without it, each unit records ``python-only`` plus
    the reason and the run stays ``run`` rather than ``skipped``, because the
    goldens were still checked.
    """

    status: str = "run"                            # run | skipped
    skippedReason: str = ""
    #: Which backend :func:`solve_datalog` would pick under ``auto``.
    backend: str = ""                              # souffle | python
    souffleAvailable: bool = False
    packsChecked: int = 0
    packsAgreeing: int = 0
    packsFailing: int = 0
    packs: list[RulePackCheck] = field(default_factory=list)
    #: Mistakes in the shipped rulesets, such as a misspelled predicate, each as
    #: ``ruleset: sentence``. A rule with one derives nothing and raises no error.
    ruleIssues: list[str] = field(default_factory=list)
    notes: str = ""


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
class ChainChecks:
    targetChains: list[str] = field(default_factory=list)
    evmVersion: str = ""
    push0Risk: bool = False
    blockPropertyUsage: list[str] = field(default_factory=list)
    sequencerAware: bool = False
    hardcodedAddresses: list[str] = field(default_factory=list)
    gasModelRisks: list[str] = field(default_factory=list)
    notes: str = ""


@dataclass
class Environment(_Artefact):
    framework: str = ""
    compilerVersions: list[str] = field(default_factory=list)
    #: ``None`` means NOT MEASURED. The optimizer is a *build* setting: only a
    #: build config (`forge config --json`) or a compilation record (Hardhat
    #: build-info) states it, and a source tree does not — no pragma encodes it.
    #: This defaulted to ``Optimizer()``, so a target with no build system (a
    #: staged snapshot of explorer-verified sources), and equally a target whose
    #: build the untrusted-build gate refused, serialised
    #: ``{"enabled": false, "runs": 0}`` from a dataclass default: "the
    #: optimizer was off" and "nothing read the setting" were the same artefact
    #: bytes, and `surface_scan` copied them into `fingerprint.compiler`.
    #: (#3699)
    optimizer: Optimizer | None = None
    #: Where `optimizer` came from — ``"foundry-config"``,
    #: ``"hardhat-build-info"``, ``"not-applicable-non-evm"``, or one of the
    #: ``"not-measured-*"`` labels naming why no build setting was read.
    optimizerSource: str = ""
    #: ``None`` means NOT MEASURED — the same distinction `optimizer` above got
    #: in #3699, which viaIR was left out of. It is a *build* setting stated by
    #: a build config or a compilation record and by nothing in the source, so
    #: on a target whose build was never resolved, never attempted, or whose
    #: project roots disagree, ``False`` is a claim nothing supports. It was
    #: also the one answer that is wrong for every package of a monorepo that
    #: does set it. Truthiness is how all five consumers read the field, so
    #: ``None`` reaches them exactly as the old default did. (#3708)
    viaIR: bool | None = None
    buildSuccess: bool = False
    # Why `buildSuccess` is False: "ok" | "failed" | "not-attempted".
    # The bool alone cannot distinguish "the target does not compile" from
    # "no compiler was ever invoked" (untrusted-build execution is off by
    # default), and a note in prose does not reach a consumer that reads the
    # field. Empty ≠ clean: a not-attempted build must not read as a failed
    # one. (#3111, #3127)
    buildStatus: str = "not-attempted"
    buildWarnings: list[str] = field(default_factory=list)
    testResults: TestResults = field(default_factory=TestResults)
    coverage: Coverage = field(default_factory=Coverage)
    chainChecks: ChainChecks = field(default_factory=ChainChecks)
    notes: str = ""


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
    #: ``None`` means NOT MEASURED, which is the on-chain case: the CBOR footer
    #: solc appends to deployed bytecode encodes the compiler version and the
    #: metadata hash and NOTHING about the optimizer — those settings live only
    #: in the full metadata JSON behind that hash. This defaulted to
    #: ``Optimizer()`` and every bytecode-only fingerprint serialised
    #: ``{"enabled": false, "runs": 0}``, so "the optimizer was off" and "the
    #: footer cannot answer" were the same artefact. (#3698)
    optimizer: Optimizer | None = None
    #: Where `optimizer` came from — ``"foundry-artifact"``,
    #: ``"hardhat-build-info"``, or ``"not-encoded-in-cbor"`` when the entry was
    #: recovered from deployed bytecode and the settings are unrecoverable.
    optimizerSource: str = ""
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
    topic0: str = ""  # 32-byte event topic0 hash (events only)
    name: str = ""
    type: str = ""
    inputs: list[dict] = field(default_factory=list)
    outputs: list[dict] = field(default_factory=list)
    mutability: str = ""
    source: str = ""


@dataclass
class AbiFingerprint:
    address: str = ""
    #: Contract name, for a fingerprint recovered from a BUILD ARTEFACT rather
    #: than from a deployed address. Without it those entries carry an empty
    #: `address`, which every consumer treated as a wildcard: their selectors
    #: were merged into the label map of every address, one dependency
    #: artefact's `proxyPattern` became the whole target's verdict, and p5's
    #: handler generator resolved every contract to "Unknown", emitting
    #: `Handler_Unknown.t.sol`, `Handler_Unknown_2.t.sol`, … (#2757)
    name: str = ""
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
    #: The SUBJECT of the relation — the contract this entry is about. It lived
    #: only in free-text `notes`, so a `selector-overlap` entry (whose branch
    #: never set `cloneOf`) named neither side in a structured field. (#3558)
    contract: str = ""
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
    #: Where `versions` came from: ``"build-environment"`` (environment.json,
    #: i.e. a build config or an actual compile) or ``"source-pragma"`` (the
    #: in-scope sources' own ``pragma solidity`` lines). Empty when nothing
    #: declared a version. A pragma-derived list is a declared *floor*
    #: (``^0.8.0`` → ``0.8.0``), not the version a build used, and a reader
    #: cannot tell the two apart from the list alone. (#3697)
    versionsSource: str = ""
    #: ``None`` means NOT MEASURED, carried through from `environment.json`.
    #: There is no source-level fallback for this the way there is for
    #: `versions`: a `pragma solidity` line declares a compiler version and says
    #: nothing about optimizer settings, so on a target with no build system
    #: this field has no answer and must not report one. (#3699)
    optimizer: Optimizer | None = None
    #: `environment.json`'s `optimizerSource`, verbatim, so a reader of the
    #: fingerprint alone can tell a reading from an unmeasured field. (#3699)
    optimizerSource: str = ""
    #: ``None`` means NOT MEASURED, carried through from `environment.json`
    #: alongside `optimizer`. (#3708)
    viaIR: bool | None = None


@dataclass
class Dependency:
    name: str = ""
    type: str = ""
    files: list[str] = field(default_factory=list)
    bugFamilies: list[str] = field(default_factory=list)
    #: The range the manifest declares, e.g. ``^4.2.0``. `scope_recon` reads it
    #: into `ScopeDependency.version` in p0 and `_build_dependencies` used to
    #: drop it at the p0→p1 seam, so every npm entry reached the artefact as a
    #: bare name and the known-vulnerable-dependency check could never run.
    #: (#3564)
    declaredRange: str = ""
    #: The version actually on disk, from ``node_modules/<pkg>/package.json``.
    #: The delta against `declaredRange` is the whole point: on the Mochi target
    #: `^4.2.0` resolved to 4.9.6 in the audit harness against a contest-era
    #: ~4.3.x, six minor versions of the library its proxy, access-control and
    #: math all come from. `_read_lib_package` already read this; it went to a
    #: raw text file instead of the artefact. (#3564)
    resolved: str = ""
    #: Typed-decision answers: ``isIntegration`` per file, whether the import
    #: really is this dependency rather than a same-named local interface
    #: (#2821). Never removes a dependency. Absent without
    #: ``TYPESAFE_API_KEY``. (#3857)
    jev: dict = field(default_factory=dict)


@dataclass
class SuiteCoverage:
    linePercent: float = 0.0
    statementPercent: float = 0.0
    branchPercent: float = 0.0
    functionPercent: float = 0.0
    zeroCoverage: list[str] = field(default_factory=list)
    lowBranchCoverage: list[str] = field(default_factory=list)


@dataclass
class SuiteScan:
    testCount: int = 0
    revertTestCount: int = 0
    invariantTestCount: int = 0
    forkTestCount: int = 0
    testActors: list[str] = field(default_factory=list)
    categoriesTested: list[str] = field(default_factory=list)
    adversarialTestsExist: bool = False
    testCoverage: SuiteCoverage = field(default_factory=SuiteCoverage)
    untestedPaths: list[str] = field(default_factory=list)
    bulloakTreeFiles: int = 0
    bulloakMissingBranches: list[str] = field(default_factory=list)
    formalSpecs: list[str] = field(default_factory=list)
    #: Test cases per suite language, e.g. ``{"solidity": 1, "js": 20}``. One
    #: total hid the shape of the suite: a monorepo's Hardhat cases and the
    #: harness's own Foundry smoke test summed into a single scalar. (#3563)
    testsByFramework: dict[str, int] = field(default_factory=dict)
    #: Why the coverage half of the scan is not a measurement, when it is not.
    #: "no tests exist" and "tests exist and cannot run" are different findings
    #: with different remediation, and this used to be a log line. (#3563)
    coverageLimitation: str = ""
    #: Typed-decision answers: the categories a test BODY exercises, added to
    #: ``categoriesTested`` with their decision ids, and the name-matched set
    #: as ``heuristicValue``. Never removes a category. Absent without
    #: ``TYPESAFE_API_KEY``. (#3878)
    jev: dict = field(default_factory=dict)


@dataclass
class ErcComplianceDiff:
    contract: str = ""
    standard: str = ""
    function: str = ""
    issue: str = ""
    specRequirement: str = ""
    composabilityImpact: str = ""
    risk: str = ""


@dataclass
class IntegrationHazard:
    """A version-specific known-dangerous integration pattern for an external
    protocol the target composes with."""
    protocol: str = ""
    version: str = ""
    file: str = ""
    line: int = 0
    hazard: str = ""
    requiredGuard: str = ""
    guardFound: bool = False
    risk: str = ""  # critical | high | medium | low
    note: str = ""
    #: Typed-decision answers: ``isIntegration`` (is this really the
    #: protocol), ``guardPresent`` (beside ``guardFound``) and ``guardObserved``
    #: when the guard is present above the bar. Ranks the row, never removes
    #: it. Absent without ``TYPESAFE_API_KEY``. (#3857)
    jev: dict = field(default_factory=dict)


@dataclass
class Fingerprint(_Artefact):
    protocol: str = ""
    category: str = ""
    #: Target framework — "foundry" | "hardhat" | "soroban" | "ape" | … .
    #: 14 call sites read `fingerprint.get("framework")` and five have no
    #: fallback, so their Soroban branches could never execute: the model (and
    #: the template) declared no such field, so `run_surface_scan` — which
    #: resolves the framework from environment.json/scope.json — had nowhere to
    #: record it. (#2742)
    framework: str = ""
    chains: list[str] = field(default_factory=list)
    scope: Scope = field(default_factory=Scope)
    compiler: Compiler = field(default_factory=Compiler)
    upgradeModel: str = ""
    #: The same three-state claim as ``scope.upgradeSurface``: ``detected``,
    #: ``none-found`` (source was scanned and no upgrade surface matched) or
    #: ``unknown`` (nothing to scan, or the typed answer was unsure). An empty
    #: ``upgradeModel`` alone read as "not upgradeable", the one claim a
    #: pattern scan is not entitled to make, and p1 had no field to say less.
    #: (#3412, #3823)
    upgradeSurface: str = ""
    #: The largest in-scope contract — the one a harness, a spec scaffold or a
    #: member lookup binds to by default. FIVE readers (`prepare_invariant_
    #: expressions`, `design_model_check`, `two_instance_harness`,
    #: `automated_exploit_prep`, the CLI) and NO writer: the field was never
    #: declared here, so `public_members(repo, "")` returned `[]` on every task
    #: of every target and `design_model_check` silently scaffolded against the
    #: literal string "Target". Same dead-field class as #3554's
    #: `scope.severityRubric`. (#3574)
    primaryContract: str = ""
    ercsDetected: list[str] = field(default_factory=list)
    assemblyUsed: bool = False
    dependencies: list[Dependency] = field(default_factory=list)
    testScan: SuiteScan = field(default_factory=SuiteScan)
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
    ercComplianceDiff: list[ErcComplianceDiff] = field(
        default_factory=list
    )
    #: Why a bytecode-tier fingerprint list is empty, keyed by producer name
    #: ("metadataFingerprints", "selectorFingerprints", …). These five tools all
    #: need deployed bytecode, so on a source-only engagement each writes `[]` —
    #: which is byte-identical to "analysed the bytecode and found nothing to
    #: report". Neither the list nor the artifact said which had happened, so a
    #: whole tier of the phase read as covered when it had never had an input.
    #: Absent key = the producer ran against real input. (#3311)
    fingerprintCoverage: dict = field(default_factory=dict)
    compositionModel: str = ""
    #: Set when the keyword-derived `category` disagrees with the protocol type
    #: Phase 0 already established in target-profile.json. The category drives
    #: downstream routing — a Cosmos bridge read as `governance-timelock` had its
    #: bridge-replay invariant branch suppressed and got an attack tree about
    #: proposals and a timelock it does not have. A bag-of-keywords inference and
    #: a scoping decision disagreeing is exactly the signal worth surfacing, so
    #: record it rather than letting the weaker one win silently. (#3311)
    categoryDisagreement: str = ""
    unusualPatterns: list[str] = field(default_factory=list)
    specialistModule: str = ""
    notes: str = ""
    #: Why the measured fields below are not a measurement. Set when the
    #: path-segment classifier sorted every source file into test/dependency and
    #: `scope.sourceContracts` came back 0: on a project whose contracts live
    #: under `test/`, every field of this artefact read 0 / `[]` / "none
    #: detected" and nothing distinguished it from a clean scan of a trivial
    #: codebase. Empty = the scan had real input. (#3499)
    coverageLimitation: str = ""
    # Parsed solidity-metrics output (cyclomatic/complexity data). Doc 1.2.1.6
    # feeds this into fingerprint.json so complexity-driven prioritization (Q20)
    # has data to consume. Empty dict when the tool is absent or produced no
    # parseable output (degraded run).
    complexityMetrics: dict = field(default_factory=dict)
    # Soroban/Stellar p1 signals (empty on EVM targets). Populated by the
    # Soroban branch of Pass 1 Surface Scan so the Soroban trust boundaries and
    # environment-audit assumptions in Phase 2 can fire (storage-TTL exhaustion,
    # panic/unwrap DoS). storagePatterns maps ledger storage tier
    # ("persistent"/"temporary"/"instance") → occurrence count. (#1268)
    storagePatterns: dict = field(default_factory=dict)
    panicCount: int = 0
    unwrapCount: int = 0
    #: Typed-decision answers beside the heuristic values they sit next to,
    #: keyed by the field they fed (``scope``, ``category``, ``ercsDetected``,
    #: ``upgradeModel``, ``compositionModel``). Empty, and so absent from the
    #: artifact, on a run without ``TYPESAFE_API_KEY``. (#3713)
    jev: dict = field(default_factory=dict)


# ── actors.json ─────────────────────────────────────────────────────────────

@dataclass
class Actor:
    name: str = ""
    trustLevel: str = ""
    powers: list[str] = field(default_factory=list)
    #: power -> the modifier or role check that enforces it, e.g.
    #: ``"setTokenURI (contracts/X.sol)" -> "onlyRole(DEFAULT_ADMIN_ROLE)"``.
    #: The extractor knows this (it is how the power was attributed to the
    #: actor) and used to discard it, which left p2 emitting the prose "Only
    #: default-admin can setTokenURI" with no handle on *how* that is enforced
    #: — so the property could never be checked mechanically. (#3313)
    enforcedBy: dict = field(default_factory=dict)
    instant: bool = False
    timelocked: bool = False
    timelockDelay: str = ""
    type: str = ""
    #: Typed-decision answers: ``powers`` (which actor holds each power) and
    #: ``trustLevel``, each beside the heuristic value. Absent without
    #: ``TYPESAFE_API_KEY``. (#3831, #3835)
    jev: dict = field(default_factory=dict)


@dataclass
class Actors(_Artefact):
    actors: list[Actor] = field(default_factory=list)
    trustBoundaries: list[str] = field(default_factory=list)
    authModel: str = ""
    # Functions that mutate state / move value / grant authority but carry no
    # access-control guard, so the "missing auth" trust boundary in Phase 2 can
    # fire. Soroban-only when added (#[contractimpl] functions with no
    # require_auth) — which meant every EVM target reported a definite `[]` from
    # a dataclass default, indistinguishable from a genuinely clean contract, and
    # `trust_boundaries` / `threat_outputs` both branch on `len(...)` alone. The
    # EVM pass is now real; `coverageLimitation` below records when it is not.
    # (#1268, #3561)
    missingAuthFunctions: list[str] = field(default_factory=list)
    #: Why `missingAuthFunctions` is not a measurement, when it is not. Empty on
    #: a run where the pass genuinely executed. (#3561)
    coverageLimitation: str = ""
    #: Typed-decision answers beside the listed functions:
    #: ``missingAuthFunctions`` / ``unprotectedSetters`` map each listed
    #: function to the probability an unprivileged caller reaches its state
    #: write. A ranking signal: nothing is dropped from either list. Absent
    #: without ``TYPESAFE_API_KEY``. (#3840)
    jev: dict = field(default_factory=dict)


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
    callbackTriggers: list[str] = field(default_factory=list)
    pausableRisks: list[str] = field(default_factory=list)
    blocklistRisks: list[str] = field(default_factory=list)
    upgradeableTokenRisks: list[str] = field(default_factory=list)
    multiEntryPointRisks: list[str] = field(default_factory=list)
    flashMintRisks: list[str] = field(default_factory=list)
    # Additional value-flow scans (docs 1.2.3): address(this).balance used in
    # accounting is force-feedable via selfdestruct/coinbase; receive()/fallback()
    # presence determines whether ETH sends to this contract can be trapped.
    forceSentEthRisks: list[str] = field(default_factory=list)
    hasReceive: bool = False
    hasFallback: bool = False


@dataclass
class MevExposure:
    sandwichTargets: list[str] = field(default_factory=list)
    frontrunTargets: list[str] = field(default_factory=list)
    backrunTargets: list[str] = field(default_factory=list)
    sequencerRisk: bool = False
    slippageProtection: str = ""
    uselessDeadlines: list[str] = field(default_factory=list)
    blockStuffingRisks: list[str] = field(default_factory=list)


@dataclass
class RoundingStrategy:
    direction: str = ""
    sensitivePaths: list[str] = field(default_factory=list)
    consistent: bool = True
    unsafeCasts: list[str] = field(default_factory=list)
    phantomOverflowSites: list[str] = field(default_factory=list)
    divisionZeroRisks: list[str] = field(default_factory=list)


@dataclass
class EconomicParams:
    feeRates: list[str] = field(default_factory=list)
    thresholds: list[str] = field(default_factory=list)
    caps: list[str] = field(default_factory=list)
    hardcodedConstants: list[str] = field(default_factory=list)
    magicNumbers: list[str] = field(default_factory=list)


@dataclass
class OracleRisks:
    multiOracleNoDeviation: list[str] = field(default_factory=list)
    decimalMismatches: list[str] = field(default_factory=list)
    twapShortWindows: list[str] = field(default_factory=list)
    roundCompletenessGaps: list[str] = field(default_factory=list)
    timeStalenessGaps: list[str] = field(default_factory=list)
    unvalidatedZeroPrice: list[str] = field(default_factory=list)
    l2GracePeriodMissing: list[str] = field(default_factory=list)
    hasOracleFallback: list[str] = field(default_factory=list)


@dataclass
class ReturnValueAssumption:
    file: str = ""
    line: int = 0
    externalCall: str = ""
    returnHandling: str = ""  # discarded | checked | arithmetic | control-flow
    risk: str = ""  # high | medium | low
    note: str = ""


@dataclass
class ValueCustody:
    """Where the contract holds value.

    ``direct`` / ``external`` / ``accountingOnly`` are display strings for a human
    reader ("contracts/TransactionManager.sol (bridge custody: relayer)") and are
    kept unchanged. They are not actionable: they name a file and a guessed role,
    never the ledger, its key path, or which token.

    ``ledgers`` and ``custodiedAssets`` are that same custody as **structure** —
    each ledger with its declared type, key path, file:line and the functions
    that credit and debit it. Added, not substituted: the prose stays for the
    reader, the structure is what a solvency property, a lane briefing and the
    economic model can actually consume. (#3323)
    """

    direct: list[str] = field(default_factory=list)
    external: list[str] = field(default_factory=list)
    accountingOnly: list[str] = field(default_factory=list)
    ledgers: list[dict] = field(default_factory=list)
    custodiedAssets: list[dict] = field(default_factory=list)
    custodyNote: str = ""


@dataclass
class TokenCompatibilityCheck:
    """One token weird-behaviour dimension, checked against one function.

    ``status`` is the real verdict and has four values:

    * ``"safe"``          — the hazard applies here and the code handles it.
    * ``"unsafe"``        — the hazard applies here and the code does not.
    * ``"notApplicable"`` — the hazard's precondition is absent (e.g. no inbound
      token pull, so fee-on-transfer cannot unback anything).
    * ``"unknown"``       — the function moves value through an indirection this
      source-level pass cannot follow (a library/helper such as Connext's
      ``LibAsset.transferAsset`` / ``LibERC20.wrapCall``), so nothing was
      decided.

    ``safe`` stays a bool for existing consumers and means *affirmatively safe*
    — it is False for ``unsafe``, ``notApplicable`` **and** ``unknown``. Reading
    "not safe" as "unsafe" therefore over-reports rather than under-reports;
    consumers that care about the difference read ``status``. Collapsing
    ``notApplicable`` and ``unknown`` into ``safe=True`` is what let a function
    nobody examined render as a clean cell. (#3302)
    """

    safe: bool = False
    pattern: str = ""
    status: str = "unknown"
    #: The typed answer that decided an ``unknown`` row, with ``heuristicValue``
    #: ``"unknown"`` beside it. Only an ``unknown`` row is ever asked, and an
    #: unsure answer leaves it ``unknown``. Absent without
    #: ``TYPESAFE_API_KEY``. (#3846)
    jev: dict = field(default_factory=dict)


@dataclass
class TokenCompatibilityEntry:
    function: str = ""
    file: str = ""
    feeOnTransfer: TokenCompatibilityCheck = field(
        default_factory=TokenCompatibilityCheck
    )
    rebasing: TokenCompatibilityCheck = field(
        default_factory=TokenCompatibilityCheck
    )
    erc777Callback: TokenCompatibilityCheck = field(
        default_factory=TokenCompatibilityCheck
    )
    zeroDecimals: TokenCompatibilityCheck = field(
        default_factory=TokenCompatibilityCheck
    )
    noReturnTransfer: TokenCompatibilityCheck = field(
        default_factory=TokenCompatibilityCheck
    )
    pausable: TokenCompatibilityCheck = field(
        default_factory=TokenCompatibilityCheck
    )
    blocklist: TokenCompatibilityCheck = field(
        default_factory=TokenCompatibilityCheck
    )
    # Why this function is in the matrix, and what the scan could see of it:
    # ``selectedBy`` is "movesValue" (a token/ETH movement was found in the body)
    # or "name" (a value-moving name with no movement visible here), and
    # ``indirectCalls`` names the helper/library calls that move the value out of
    # this pass's reach — the reason a check can come back ``unknown``. Both are
    # what lets a reader tell an unexamined function from a clean one. (#3302)
    selectedBy: str = ""
    indirectCalls: list[str] = field(default_factory=list)


@dataclass
class ApprovalExposureEntry:
    file: str = ""
    line: int = 0
    token: str = ""
    spender: str = ""
    amount: str = ""
    spenderUpgradeable: bool = False
    revocationExists: bool = False
    risk: str = ""  # critical | high | medium | low
    note: str = ""


@dataclass
class Permit2Entry:
    file: str = ""
    line: int = 0
    kind: str = ""  # approve-permit2 | allowance-transfer | signature-transfer | permit
    token: str = ""
    spender: str = ""
    amount: str = ""
    expiration: str = ""
    risk: str = ""  # critical | high | medium | low
    note: str = ""


@dataclass
class SignatureSemanticEntry:
    file: str = ""
    line: int = 0
    category: str = ""  # ecrecover | erc1271 | permit | malleability | eip712 | replay
    pattern: str = ""
    risk: str = ""  # critical | high | medium | low | info
    note: str = ""


@dataclass
class SignatureSemantics:
    ecrecoverSites: list[SignatureSemanticEntry] = field(default_factory=list)
    erc1271Sites: list[SignatureSemanticEntry] = field(default_factory=list)
    permitSites: list[SignatureSemanticEntry] = field(default_factory=list)
    malleabilityRisks: list[SignatureSemanticEntry] = field(default_factory=list)
    domainSeparatorIssues: list[SignatureSemanticEntry] = field(default_factory=list)
    replayRisks: list[SignatureSemanticEntry] = field(default_factory=list)


@dataclass
class ValueFlow(_Artefact):
    valueCustody: ValueCustody = field(default_factory=ValueCustody)
    feeExtractionPoints: list[str] = field(default_factory=list)
    accountingModel: str = ""
    tokenSurface: TokenSurface = field(default_factory=TokenSurface)
    mevExposure: MevExposure = field(default_factory=MevExposure)
    roundingStrategy: RoundingStrategy = field(default_factory=RoundingStrategy)
    economicParams: EconomicParams = field(default_factory=EconomicParams)
    oracleRisks: OracleRisks = field(default_factory=OracleRisks)
    returnValueAssumptions: list[ReturnValueAssumption] = field(default_factory=list)
    tokenCompatibilityMatrix: list[TokenCompatibilityEntry] = field(
        default_factory=list
    )
    approvalExposure: list[ApprovalExposureEntry] = field(default_factory=list)
    permit2Usage: list[Permit2Entry] = field(default_factory=list)
    signatureSemantics: SignatureSemantics = field(default_factory=SignatureSemantics)
    #: Typed-decision answers per value-moving function (``functions``: custody
    #: role, rounding direction, MEV vectors) and for the target-level
    #: ``accountingModel``, each beside the helper-name value it sits next to.
    #: Absent without ``TYPESAFE_API_KEY``. (#3852)
    jev: dict = field(default_factory=dict)


# ── value-flow-completeness.json ────────────────────────────────────────────
#
# Negative-space (missing-mechanism) analysis: the defect is the *absence* of a
# required mechanism. Every other pass reads the code that exists; there is
# nothing to read for an absent payout function, so a value sink with no drain
# leaves no trace. This artefact builds a value-flow graph over value-holding
# storage, enumerates each node's inflows vs outflows across the whole contract
# set, and flags the gaps — a sink with no drain, a lock set but never cleared, a
# value mapping written but never read. The intent signal from expected-policies
# (#1979) suppresses deliberate sinks (burn / permanent donation). (#1980)


@dataclass
class NegativeSpaceFinding:
    id: str = ""
    # sink-no-drain | lock-never-cleared | write-only-mapping
    template: str = ""
    node: str = ""            # the value-holding storage variable
    contract: str = ""
    file: str = ""
    line: int = 0
    inflows: list[str] = field(default_factory=list)   # file:function that credit it
    outflows: list[str] = field(default_factory=list)  # file:function that drain it
    severity: str = "medium"
    confidence: str = "low"
    intentSuppressed: bool = False   # a policy marks this an intentional sink
    rationale: str = ""
    #: The typed answer to "is this sink intended to be non-recoverable?", the
    #: bar it had to clear, and the keyword verdict as ``heuristicValue``.
    #: Absent without ``TYPESAFE_API_KEY``. (#3875)
    jev: dict = field(default_factory=dict)


@dataclass
class ValueFlowCompleteness(_Artefact):
    status: str = "run"
    nodesAnalyzed: int = 0
    findingCount: int = 0
    findings: list[NegativeSpaceFinding] = field(default_factory=list)
    suppressed: list[NegativeSpaceFinding] = field(default_factory=list)
    #: What the analysis structurally cannot reach, stamped on EVERY run rather
    #: than only the vacuous ones. `status: "run"`, `findingCount: 0` and
    #: `suppressed: 0` together read as three affirmative signals — checked,
    #: nothing filtered, nothing found — for a pass that queries three of the
    #: eleven rules `negative_space.dl` declares, over `uintN` state variables
    #: only. `suppressed` counts exactly one thing (nodes an expected-policy
    #: clause declared an intentional burn); everything else dropped is counted
    #: nowhere. (#3560)
    coverageLimitation: str = ""
    #: ``declarations seen → nodes kept → nodes with facts``, so "10 nodes from
    #: 35 contracts" is visibly a filter result rather than a measurement.
    #: (#3560)
    nodeFunnel: dict[str, int] = field(default_factory=dict)
    notes: str = ""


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
    # Source files where this state was observed. Kept separate from
    # entryFunctions (which is strictly function names) so file paths are no
    # longer mislabelled as entry functions. (#1766)
    files: list[str] = field(default_factory=list)


@dataclass
class TimingDependency:
    pattern: str = ""
    files: list[str] = field(default_factory=list)


@dataclass
class LivenessDependency:
    """Q15: an off-chain actor the protocol depends on being *alive* (and acting
    honestly-in-time) for correctness or solvency — keepers, liquidators,
    relayers, oracle updaters, the L2 sequencer, guardians, epoch crankers.

    Distinct from Q3 trust boundaries ("who is trusted to be honest") — this is
    "who is trusted to be *available*", and what breaks if they are not."""
    actor: str = ""
    files: list[str] = field(default_factory=list)
    impact: str = ""


@dataclass
class ErrorHandlingIssue:
    pattern: str = ""
    files: list[str] = field(default_factory=list)


@dataclass
class EncodingRisk:
    pattern: str = ""
    files: list[str] = field(default_factory=list)
    # Which risk family this entry belongs to. Every non-encoding family
    # (governance, bridge, flash-loan, EVM, logic, info-disclosure, upgrade) is
    # collected into `AttackSurface.encodingRisks`, so without a discriminator
    # a bridge or proxy risk reached Phase 2 tagged as an ABI/calldata risk and
    # `boundary_analysis` built a "calldata decoding mismatch" cluster around
    # it. Defaults to the encoding family so existing producers are unchanged.
    # (#2843)
    category: str = "encoding"


@dataclass
class AttackSurfaceEntry:
    target: str = ""
    priority: str = ""
    rationale: str = ""
    #: Externally reachable functions in `target`, when `target` names a file.
    #: The ranking is per file, so `target` is a path — but every consumer that
    #: wants to reason about an attack surface needs the entry points, and with
    #: only a path the Phase-2 flow-spec matcher had nothing to bind to and
    #: produced empty call chains. Function names, never paths (#1766). (#3311)
    entryFunctions: list[str] = field(default_factory=list)
    #: Typed-decision answers: a risk Score per entry function, the file's
    #: ordering ``score`` and the size proxy as ``heuristicValue``. Ordering
    #: only. Absent without ``TYPESAFE_API_KEY``. (#3870)
    jev: dict = field(default_factory=dict)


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
    #: Which producer measured this: ``forge``, ``hardhat``, or both when the
    #: two were reconciled. Two producers write this same block and neither used
    #: to say which one won, so an ordering-dependent result was indistinguishable
    #: from a considered one. (#3469)
    source: str = ""
    #: Why this is not a measurement, when it is not. It lived only in the raw
    #: analysis text, so `attack-surface.json` carried a fully-populated
    #: zero-coverage list with nothing marking it unmeasured. (#3468)
    degraded: str = ""
    #: How two producers' results were combined, when both ran. (#3469)
    reconciliation: str = ""


@dataclass
class AttackSurface(_Artefact):
    dependencies: list[Dependency] = field(default_factory=list)
    asyncBoundaries: list[AsyncBoundary] = field(default_factory=list)
    lifecycle: list[LifecycleState] = field(default_factory=list)
    timingDeps: list[TimingDependency] = field(default_factory=list)
    invariants: list[str] = field(default_factory=list)
    errorHandling: list[ErrorHandlingIssue] = field(default_factory=list)
    encodingRisks: list[EncodingRisk] = field(default_factory=list)
    livenessDeps: list[LivenessDependency] = field(default_factory=list)
    attackSurface: list[AttackSurfaceEntry] = field(default_factory=list)
    testCoverage: CoverageAnalysis = field(default_factory=CoverageAnalysis)
    questionsAnswered: int = 0
    gaps: list[str] = field(default_factory=list)
    # Soroban/Stellar p1 signal (empty on EVM targets). Populated by the Soroban
    # branch of Phase 1.4 with value-movement sites (cross-contract invokes and
    # token transfer/mint/burn calls). Each entry carries a "mechanism" string so
    # the Soroban cross-contract-invoke trust boundary in Phase 2 can fire. (#1268)
    valueFlows: list[dict] = field(default_factory=list)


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
class DfgEntry:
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
class Visualizations(_Artefact):
    callGraphs: list[VisualizationEntry] = field(default_factory=list)
    inheritanceGraphs: list[VisualizationEntry] = field(default_factory=list)
    sequenceDiagrams: list[VisualizationEntry] = field(default_factory=list)
    flattenedFiles: list[VisualizationEntry] = field(default_factory=list)
    storageMaps: list[StorageMapEntry] = field(default_factory=list)
    # The SYMBOLIC slot map (#3352): every storage access as the address it
    # writes, including the assembly `sstore` the compiler's layout cannot see
    # and the ERC-7201 namespace `storageMaps` renders as an empty diagram.
    # Carries the keccak-injectivity assumption every downstream disjointness
    # claim rests on.
    storageSlotMap: dict = field(default_factory=dict)
    cfgs: list[CfgEntry] = field(default_factory=list)
    dfgs: list[DfgEntry] = field(default_factory=list)
    decompilations: list[DecompilationEntry] = field(default_factory=list)
    notes: str = ""
    #: ``{field: producer}`` — which tool last populated each key. Five tools
    #: write this artefact and each rewrites the whole file; two of them carried
    #: the others' fields forward from a hand-maintained list with entries
    #: missing, so a producer with nothing to contribute zeroed a producer that
    #: had resolved six storage maps, and the only way to see it was to re-run
    #: the tools in a different order. The stamp makes a clobber legible in the
    #: artefact. (#3504)
    writtenBy: dict = field(default_factory=dict)


# ── Storage layout diff (Phase 1.7.2 extension) ───────────────────────────


@dataclass
class StorageSlotDiff:
    slot: str = ""  # primary slot (head slot if present, else base slot)
    contract: str = ""
    oldLabel: str = ""
    newLabel: str = ""
    oldType: str = ""
    newType: str = ""
    oldSlot: str = ""  # slot in the base layout ("" if added)
    newSlot: str = ""  # slot in the head layout ("" if removed)
    oldOffset: int = 0
    newOffset: int = 0
    change: str = ""  # added | removed | type-changed | shifted | renamed
    #                 # | nested-type-changed | nested-grown | nested-renamed
    risk: str = ""
    # Where inside a user-defined type the change is, for the ``nested-*``
    # changes. The top-level fields describe the *variable*, and on a nested
    # change every one of them is identical on both sides (that is exactly why
    # the change was invisible), so without this the row cannot say what moved.
    # (#3712)
    detail: str = ""


@dataclass
class StorageLayoutDiffReport(_Artefact):
    baseCommit: str = ""
    headCommit: str = ""
    contractsCompared: list[str] = field(default_factory=list)
    diffs: list[StorageSlotDiff] = field(default_factory=list)
    gapExhausted: list[str] = field(default_factory=list)
    gapUndersized: list[str] = field(default_factory=list)
    newSlotCollisions: list[str] = field(default_factory=list)
    namespaceCollisions: list[str] = field(default_factory=list)
    # Assembly-computed slots that moved across the upgrade (#3352). The declared
    # layout cannot see these at all — solc does not know an `sstore` to a
    # computed slot happened — so a proxy whose assembly slot drifted read as a
    # clean diff. Fed from the symbolic slot map.
    assemblySlotDrift: list[str] = field(default_factory=list)
    safe: bool = True
    notes: str = ""


# ── ERC compliance matrix (Phase 1 extension) ─────────────────────────────


@dataclass
class ErcComplianceCheck:
    checkId: str = ""
    ercStandard: str = ""
    requirement: str = ""
    contract: str = ""
    function: str = ""
    status: str = ""  # pass | fail | warning | not-applicable
    detail: str = ""
    severity: str = ""


@dataclass
class ErcConformance:
    """Per-contract interface conformance summary for a detected standard.

    Captures the selector/event conformance axes (which required functions and
    events are present) plus behavioural deviations (e.g. USDT-style
    no-return-bool ERC-20, missing ERC-721 receiver hook). (#916)
    """
    ercStandard: str = ""
    contract: str = ""
    conformant: bool = True
    missingSelectors: list[str] = field(default_factory=list)
    missingEvents: list[str] = field(default_factory=list)
    deviations: list[str] = field(default_factory=list)
    detail: str = ""


@dataclass
class ErcComplianceMatrix(_Artefact):
    detectedStandards: list[str] = field(default_factory=list)
    checks: list[ErcComplianceCheck] = field(default_factory=list)
    ercConformance: list[ErcConformance] = field(default_factory=list)
    passCount: int = 0
    failCount: int = 0
    warningCount: int = 0
    #: ``checked`` | ``no-standard-surface`` | ``disagreement`` | ``nothing-scanned``.
    #: Two producers disagreeing about whether the target implements a standard
    #: is a signal, not a footnote — it used to be recorded in ``notes`` prose
    #: and explicitly declined ("not checked here"), which serialises identically
    #: to a genuine "implements no standards". (#3308)
    coverage: str = "checked"
    #: Standards the fingerprint reports that this scan could not localise to any
    #: scanned file. A non-empty list with ``coverage: "disagreement"`` means the
    #: two producers do not agree and neither has been believed.
    fingerprintDisagreement: list[str] = field(default_factory=list)
    #: Files dropped, and why — so an exclusion is a recorded decision.
    excludedFiles: dict = field(default_factory=dict)
    notes: str = ""


# ── graph-analysis.json ────────────────────────────────────────────────────


@dataclass
class CentralityScore:
    """Centrality metrics for a single function/contract node."""
    node: str = ""
    inDegree: int = 0
    outDegree: int = 0
    degreeCentrality: float = 0.0
    betweenness: float = 0.0
    rank: int = 0
    classification: str = ""  # hub | authority | bridge | peripheral


@dataclass
class CallGraphEntryPoint:
    function: str = ""
    contract: str = ""
    reachableCount: int = 0
    maxDepth: int = 0


@dataclass
class CallGraphSink:
    function: str = ""
    contract: str = ""


@dataclass
class GraphExternalCall:
    fromFunction: str = ""
    toFunction: str = ""
    callType: str = ""
    trustLevel: str = ""


@dataclass
class FanMetric:
    function: str = ""
    fanIn: int = 0
    fanOut: int = 0
    classification: str = ""


@dataclass
class Cycle:
    nodes: list[str] = field(default_factory=list)
    involvesExternalCall: bool = False
    involvesValueTransfer: bool = False


@dataclass
class ReachabilityEntry:
    entryPoint: str = ""
    reachable: list[str] = field(default_factory=list)
    depth: int = 0


@dataclass
class CrossContractChain:
    path: list[str] = field(default_factory=list)
    contractsCrossed: list[str] = field(default_factory=list)
    boundaryCount: int = 0
    hasCallback: bool = False


@dataclass
class CallGraphFacts:
    entryPoints: list[CallGraphEntryPoint] = field(default_factory=list)
    sinks: list[CallGraphSink] = field(default_factory=list)
    externalCalls: list[GraphExternalCall] = field(default_factory=list)
    fanMetrics: list[FanMetric] = field(default_factory=list)
    cycles: list[Cycle] = field(default_factory=list)
    reachability: list[ReachabilityEntry] = field(default_factory=list)
    crossContractChains: list[CrossContractChain] = field(default_factory=list)
    criticalPathDepth: int = 0
    centralityScores: list[CentralityScore] = field(default_factory=list)


@dataclass
class DiamondPattern:
    descendant: str = ""
    sharedAncestor: str = ""
    paths: list[list[str]] = field(default_factory=list)


@dataclass
class OverrideDepthEntry:
    function: str = ""
    contracts: list[str] = field(default_factory=list)
    depth: int = 0


@dataclass
class MultiParentEntry:
    contract: str = ""
    parents: list[str] = field(default_factory=list)
    nonInterfaceParentCount: int = 0


@dataclass
class InheritanceGraphFacts:
    diamondPatterns: list[DiamondPattern] = field(default_factory=list)
    overrideDepth: list[OverrideDepthEntry] = field(default_factory=list)
    rootContracts: list[str] = field(default_factory=list)
    leafContracts: list[str] = field(default_factory=list)
    multiParent: list[MultiParentEntry] = field(default_factory=list)


@dataclass
class SequenceCall:
    fromParticipant: str = ""
    toParticipant: str = ""
    function: str = ""
    isReturn: bool = False
    order: int = 0


@dataclass
class InteractionChain:
    source: str = ""
    participants: list[str] = field(default_factory=list)
    calls: list[SequenceCall] = field(default_factory=list)


@dataclass
class CallbackPattern:
    source: str = ""
    reEntrantParticipant: str = ""
    callChain: list[str] = field(default_factory=list)


@dataclass
class SequenceDiagramFacts:
    interactionChains: list[InteractionChain] = field(default_factory=list)
    callbackPatterns: list[CallbackPattern] = field(default_factory=list)


@dataclass
class CfgFact:
    function: str = ""
    contract: str = ""
    loops: int = 0
    unreachableBlocks: int = 0
    cyclomaticComplexity: int = 0


@dataclass
class CfgComplexityHotspot:
    """A function flagged as a security-relevant CFG complexity hotspot."""
    function: str = ""
    contract: str = ""
    cyclomaticComplexity: int = 0
    loops: int = 0
    unreachableBlocks: int = 0
    riskTier: str = ""          # "critical" | "high" | "medium"
    riskReasons: list[str] = field(default_factory=list)
    hasHookCallback: bool = False
    isHighFanIn: bool = False
    note: str = ""


@dataclass
class ExternalCallCycle:
    """A multi-hop call cycle that contains external calls — reentrancy / composability risk."""
    cycleNodes: list[str] = field(default_factory=list)
    hopCount: int = 0
    externalCallsInCycle: list[str] = field(default_factory=list)
    maxNodeComplexity: int = 0
    hasUnreachableInCycle: bool = False
    riskLevel: str = ""         # "critical" | "high" | "medium"
    note: str = ""


@dataclass
class DeadCodeHotspot:
    """A function with unreachable CFG blocks in a security-critical context."""
    function: str = ""
    contract: str = ""
    unreachableBlocks: int = 0
    cyclomaticComplexity: int = 0
    securityContext: str = ""   # e.g. "governance", "value-moving", "auth", "high-fan-in"
    riskLevel: str = ""         # "high" | "medium"
    note: str = ""


@dataclass
class DfgFact:
    """A single data-dependency relationship from slither --print data-dependency."""
    contract: str = ""
    function: str = ""
    variable: str = ""
    dependsOn: list[str] = field(default_factory=list)


@dataclass
class TaintedValueFlow:
    """DFG × value-flow cross-reference: user-controllable input reaches a value sink."""
    contract: str = ""
    function: str = ""
    sinkVariable: str = ""
    taintSource: str = ""
    taintChain: list[str] = field(default_factory=list)
    valueFlowType: str = ""  # "transfer" | "fee" | "oracle" | "accounting"
    risk: str = ""
    note: str = ""


@dataclass
class EntryPointGap:
    function: str = ""
    reason: str = ""
    severity: str = ""


@dataclass
class StaleEntry:
    function: str = ""
    reason: str = ""


@dataclass
class EntryPointCoverage:
    gaps: list[EntryPointGap] = field(default_factory=list)
    stale: list[StaleEntry] = field(default_factory=list)
    covered: int = 0
    total: int = 0


@dataclass
class ExternalCallTrust:
    fromFunction: str = ""
    toFunction: str = ""
    resolvedActor: str = ""
    trustLevel: str = ""
    note: str = ""


@dataclass
class ValueCycle:
    cycle: list[str] = field(default_factory=list)
    valueFlows: list[dict] = field(default_factory=list)
    riskLevel: str = ""
    note: str = ""


@dataclass
class UnprotectedHighFanIn:
    function: str = ""
    fanIn: int = 0
    hasAccessControl: bool = False
    callers: list[str] = field(default_factory=list)
    note: str = ""


@dataclass
class DiamondUpgradeRisk:
    contract: str = ""
    sharedAncestor: str = ""
    upgradeType: str = ""
    riskLevel: str = ""
    note: str = ""


@dataclass
class ContractReachability:
    entryPoint: str = ""
    reachableContracts: list[str] = field(default_factory=list)
    unexpectedReach: list[str] = field(default_factory=list)
    note: str = ""


@dataclass
class CrossReferenceSummary:
    entryPointGaps: int = 0
    unknownExternals: int = 0
    valueCycles: int = 0
    unprotectedHighFanIn: int = 0
    diamondUpgradeRisks: int = 0
    unexpectedReachability: int = 0
    totalCorrelations: int = 0
    criticalCount: int = 0
    highCount: int = 0
    mediumCount: int = 0
    lowCount: int = 0


@dataclass
class CrossReferences:
    entryPointCoverage: EntryPointCoverage = field(
        default_factory=EntryPointCoverage
    )
    externalCallTrust: list[ExternalCallTrust] = field(default_factory=list)
    valueCycles: list[ValueCycle] = field(default_factory=list)
    unprotectedHighFanIn: list[UnprotectedHighFanIn] = field(
        default_factory=list
    )
    diamondUpgradeRisks: list[DiamondUpgradeRisk] = field(
        default_factory=list
    )
    contractReachability: list[ContractReachability] = field(
        default_factory=list
    )
    summary: CrossReferenceSummary = field(
        default_factory=CrossReferenceSummary
    )


@dataclass
class ParsedGraphMeta:
    source: str = ""
    tool: str = ""
    graphType: str = ""
    nodeCount: int = 0
    edgeCount: int = 0
    parseWarnings: list[str] = field(default_factory=list)


@dataclass
class ReadOnlyReentrancyDirtyWindow:
    mutatingFunction: str = ""
    externalCallInWindow: str = ""
    slotsModifiedBeforeCall: list[str] = field(default_factory=list)
    slotsModifiedAfterCall: list[str] = field(default_factory=list)


@dataclass
class ReadOnlyReentrancyEntry:
    viewFunction: str = ""
    readsSlots: list[str] = field(default_factory=list)
    dirtyDuring: ReadOnlyReentrancyDirtyWindow = field(
        default_factory=ReadOnlyReentrancyDirtyWindow
    )
    risk: str = ""
    note: str = ""
    # Repo-relative source file the surface was found in, so scope filtering can
    # match on the file path (like the sibling composability detectors) instead
    # of guessing from the contract name.
    sourceFile: str = ""


@dataclass
class HookInventoryEntry:
    """A single hook/callback site where external code gains execution."""
    file: str = ""
    function: str = ""
    hookType: str = ""
    hookSite: str = ""
    line: int = 0
    dirtyState: list[str] = field(default_factory=list)
    guards: list[str] = field(default_factory=list)
    callbackReach: list[str] = field(default_factory=list)
    valueAtRisk: bool = False
    risk: str = ""
    note: str = ""


# ── Trait / class-diagram analysis (Soroban) ───────────────────────────────


@dataclass
class MermaidClassDiagram:
    """Parsed representation of a Mermaid classDiagram."""
    traits: list[str] = field(default_factory=list)
    structs: list[str] = field(default_factory=list)
    implEdges: list[tuple[str, str]] = field(default_factory=list)
    supertraitEdges: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class TraitHierarchyFacts:
    supertraits: dict[str, list[str]] = field(default_factory=dict)
    depth: dict[str, int] = field(default_factory=dict)
    roots: list[str] = field(default_factory=list)
    leaves: list[str] = field(default_factory=list)


@dataclass
class AuthTraitEntry:
    node: str = ""
    authTraits: list[str] = field(default_factory=list)
    inherited: bool = False
    note: str = ""


@dataclass
class AuthTraitGraph:
    entries: list[AuthTraitEntry] = field(default_factory=list)
    unprotectedStructs: list[str] = field(default_factory=list)


@dataclass
class TraitSurfaceEntry:
    struct: str = ""
    traits: list[str] = field(default_factory=list)
    traitCount: int = 0
    risk: str = ""


@dataclass
class PrivilegeEscalationEntry:
    struct: str = ""
    path: list[str] = field(default_factory=list)
    escalationTraits: list[str] = field(default_factory=list)
    risk: str = ""
    note: str = ""


@dataclass
class InterfaceCompletenessEntry:
    trait: str = ""
    implementors: list[str] = field(default_factory=list)
    implementorCount: int = 0
    missing: list[str] = field(default_factory=list)
    note: str = ""


@dataclass
class TrustBoundaryEdge:
    fromNode: str = ""
    toNode: str = ""
    edgeType: str = ""
    crossesBoundary: bool = False


@dataclass
class CrossContractTrustEntry:
    struct: str = ""
    externalTraits: list[str] = field(default_factory=list)
    boundaryEdges: list[TrustBoundaryEdge] = field(default_factory=list)
    risk: str = ""
    note: str = ""


@dataclass
class UpgradeTopologyEntry:
    struct: str = ""
    upgradeTraits: list[str] = field(default_factory=list)
    controllingTraits: list[str] = field(default_factory=list)
    risk: str = ""
    note: str = ""


@dataclass
class TraitAnalysis:
    hierarchy: TraitHierarchyFacts = field(default_factory=TraitHierarchyFacts)
    authGraph: AuthTraitGraph = field(default_factory=AuthTraitGraph)
    traitSurface: list[TraitSurfaceEntry] = field(default_factory=list)
    privilegeEscalation: list[PrivilegeEscalationEntry] = field(
        default_factory=list
    )
    interfaceCompleteness: list[InterfaceCompletenessEntry] = field(
        default_factory=list
    )
    crossContractTrust: list[CrossContractTrustEntry] = field(
        default_factory=list
    )
    upgradeTopology: list[UpgradeTopologyEntry] = field(default_factory=list)
    notes: str = ""


@dataclass
class GraphAnalysis(_Artefact):
    callGraph: CallGraphFacts = field(default_factory=CallGraphFacts)
    inheritanceGraph: InheritanceGraphFacts = field(
        default_factory=InheritanceGraphFacts
    )
    sequenceDiagrams: SequenceDiagramFacts = field(
        default_factory=SequenceDiagramFacts
    )
    cfgFacts: list[CfgFact] = field(default_factory=list)
    dfgFacts: list[DfgFact] = field(default_factory=list)
    taintedValueFlows: list[TaintedValueFlow] = field(default_factory=list)
    crossReferences: CrossReferences = field(default_factory=CrossReferences)
    readOnlyReentrancy: list[ReadOnlyReentrancyEntry] = field(
        default_factory=list
    )
    hookInventory: list[HookInventoryEntry] = field(default_factory=list)
    traitAnalysis: TraitAnalysis = field(default_factory=TraitAnalysis)
    parsedGraphs: list[ParsedGraphMeta] = field(default_factory=list)
    cfgHotspots: list[CfgComplexityHotspot] = field(default_factory=list)
    externalCallCycles: list[ExternalCallCycle] = field(default_factory=list)
    deadCodeHotspots: list[DeadCodeHotspot] = field(default_factory=list)
    notes: str = ""


# ── threat-model.json ──────────────────────────────────────────────────────

@dataclass
class TrustBoundary:
    name: str = ""
    crossingData: str = ""
    validation: str = ""
    assumptions: list[str] = field(default_factory=list)
    riskLevel: str = ""
    #: Typed-model answers beside the template / risk they fed, keyed by the
    #: actor that implied the boundary. Empty (and dropped) with the model off.
    #: (#3741)
    jev: dict = field(default_factory=dict)


@dataclass
class EnvironmentAssumption:
    assumption: str = ""
    enforcedInCode: bool = False
    enforcementLocation: str = ""
    breakageConsequence: str = ""
    #: Typed-model answers about this assumption. ``enforcedInCode`` stays a
    #: bool because every consumer reads it as one (a truthy ``"unknown"``
    #: would read as enforced); the model's three-state answer, ``yes`` /
    #: ``no`` / ``unknown``, rides here as ``jev.enforcedInCode.state`` beside
    #: the regex answer. Empty with the model off. (#3744, #3749)
    jev: dict = field(default_factory=dict)


@dataclass
class RiskCluster:
    name: str = ""
    description: str = ""
    risks: list[str] = field(default_factory=list)
    relatedBoundaries: list[str] = field(default_factory=list)
    #: The typed-model answer that matched (or kept) this cluster, beside the
    #: keyword match as ``heuristicValue``. Empty with the model off. (#3743)
    jev: dict = field(default_factory=dict)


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
    #: The typed-model priority Score beside the keyword tier + boost stack
    #: (``heuristicValue``). Empty with the model off. (#3792, #3798)
    jev: dict = field(default_factory=dict)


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
    #: The typed answers behind the three flags, each with its decision id and
    #: the keyword flag as ``heuristicValue``. Absent when the model is off.
    #: (#3844)
    jev: dict = field(default_factory=dict)


@dataclass
class Hypothesis:
    hypothesis: str = ""
    riskCluster: str = ""
    testStrategy: str = ""
    # 2.1.6/2.1.7: an attack-tree leaf is tagged with the *weakest* external
    # actor able to reach it (the weakest sufficient actor sets the severity
    # floor) and a profitability verdict (profit = value − cost). ``feasibility``
    # carries the leaf's score after it is re-evaluated assuming flash-loanable
    # capital — flash loans collapse the "capital required" column to ~fee-only
    # for atomic attacks. Empty for hypotheses not derived from a tree leaf.
    weakestActor: str = ""
    profitability: str = ""
    feasibility: str = ""
    #: Typed-model answers for the test strategy, weakest actor, profitability
    #: and flash-loanability, beside the keyword ladders. Empty with the model
    #: off. (#3778)
    #: ``applicability`` (does this hypothesis apply to this target, a Noul
    #: that orders the list) and the test-strategy Choice, with decision ids.
    #: Absent, not zero, when the model is off. (#3848)
    jev: dict = field(default_factory=dict)


@dataclass
class AttackTreeNode:
    """A node in an attack-defense tree (AND/OR decomposition)."""
    goal: str = ""
    type: str = "OR"  # "AND" | "OR" | "LEAF" | "DEFENSE"
    description: str = ""
    feasibility: str = ""  # "high" | "medium" | "low" | ""
    mitigated: bool = False
    mitigatedBy: str = ""  # name of the trust-boundary defense that mitigates this leaf
    children: list[AttackTreeNode] = field(default_factory=list)
    #: Typed-model answers for a leaf's feasibility and mitigation, beside the
    #: template prior / word-overlap answer. Empty with the model off.
    #: (#3770, #3775)
    jev: dict = field(default_factory=dict)


@dataclass
class AttackTree:
    """A complete attack tree rooted at a top-level attacker goal."""
    id: str = ""
    protocolType: str = ""
    root: AttackTreeNode = field(default_factory=AttackTreeNode)
    #: The upstream typed-model decision that selected this template, beside
    #: the keyword selection. Empty with the model off. (#3762)
    jev: dict = field(default_factory=dict)


# ── attack-scenarios.json (ASP cut-set enumeration, #2013) ───────────────


@dataclass
class AttackScenario:
    """One minimal set of leaf preconditions that achieves an attack-tree root."""

    #: Stable ``SCN-###`` handle for this cut set, assigned in enumeration order.
    #: The enumerator emitted anonymous rows, so every downstream consumer had to
    #: invent its own key: the harness generator stamped ``H-unknown`` on all of
    #: them (#3292), and the mitigation cut-set had nothing to point at when it
    #: reported which path a fix severs. An id is what makes a cross-artefact
    #: id-join possible at all. (#3376)
    id: str = ""
    treeId: str = ""
    rootGoal: str = ""
    leaves: list[str] = field(default_factory=list)   # leaf goals in this cut set
    plausibility: str = ""                             # high | medium | low (weakest leaf)
    size: int = 0
    #: "target" when enumerated from the boundary tree built for THIS contract,
    #: "template" when from a protocol-class template. Without it, five
    #: flash-loan-governance scenarios read as the analysis of a Cosmos bridge.
    #: (#3313)
    derivedFrom: str = ""


@dataclass
class AttackScenarios(_Artefact):
    """Enumerated minimal attack scenarios (cut sets) per attack tree (#2013).

    The attack-tree-builder decomposes a goal into AND/OR sub-goals; this uses
    clingo to enumerate the minimal leaf-precondition combinations that satisfy
    each root — the concrete attack scenarios — ranked by plausibility (weakest
    leaf's feasibility) then size. No-ops (status ``skipped``) when clingo is
    absent.
    """

    status: str = "run"                                # run | skipped
    solver: str = "clingo"
    skippedReason: str = ""
    scenarios: list[AttackScenario] = field(default_factory=list)
    treesAnalyzed: int = 0
    truncated: list[str] = field(default_factory=list)  # tree ids skipped (too many leaves)
    notes: str = ""


# ── mitigation-cutset.json (the remediation dual of the attack tree, #3376) ──
#
# `logic/mitigation.py` (#2090) computes the smallest set of guards that breaks
# every enumerated attack path — a minimal hitting set over the cut sets. It was
# written, tested in isolation and then imported by nothing, so p2 built the tree
# and the "what is the smallest fix set that breaks it" question had nowhere to
# run. These models are the artefact that question now writes to.


@dataclass
class MitigationFix:
    """One guard in the cut set, with the attack paths it severs."""

    id: str = ""                                        # FIX-###
    leaf: str = ""                                      # the leaf precondition it neutralizes
    rank: int = 0                                       # 1 = severs the most paths
    pathsSevered: int = 0
    #: ``pathsSevered`` over the cuttable-path total, 0..1. The ranking key that
    #: makes "this fix breaks four paths" outrank "this one breaks a single leaf".
    coverage: float = 0.0
    scenarioIds: list[str] = field(default_factory=list)
    treeIds: list[str] = field(default_factory=list)
    #: The most plausible path this fix severs (high | medium | low), so a guard
    #: that closes an easy attack outranks one that closes only a hard one.
    topPlausibility: str = ""
    #: Paths this fix is the ONLY chosen guard for. Dropping it reopens them.
    soleGuardFor: list[str] = field(default_factory=list)


@dataclass
class MitigationPathCoverage:
    """One enumerated attack path and the chosen guards that break it."""

    scenarioId: str = ""                                # joins AttackScenario.id
    treeId: str = ""
    rootGoal: str = ""
    plausibility: str = ""
    leafCount: int = 0
    severedBy: list[str] = field(default_factory=list)  # MitigationFix ids
    #: False when the path carries no leaf precondition at all. Such a path is
    #: unconditionally reachable, so no guard over the leaves can break it, and
    #: reporting it as covered would be the lie this field exists to prevent.
    cuttable: bool = True


@dataclass
class MitigationCutSet(_Artefact):
    """The minimal set of guards that breaks every enumerated attack path (#3376).

    Reads the ASP cut-set enumeration in ``attack-scenarios.json`` and answers its
    dual. ``status`` is ``skipped`` when there is no enumeration to reason over,
    so "no attack path was analysed" never reads as "no fix is needed".
    """

    status: str = "run"                                 # run | skipped
    skippedReason: str = ""
    #: How the hitting set was found: ``exact`` (a provably minimum set),
    #: ``greedy`` (an approximation past the solver's exact-search limit) or
    #: ``trivial`` (nothing to cut). Logos is the solver; without it the
    #: artefact is ``skipped``.
    method: str = ""
    optimal: bool = False
    #: Where the cut paths came from: ``target-derived`` (all from this target's
    #: own trust boundaries), ``template`` (all stock scenarios for the protocol
    #: class) or ``mixed``. A set that is provably minimum over a template is not
    #: provably minimum over the target, so ``template`` forces ``optimal`` false
    #: and suffixes ``method``. (#3464)
    pathProvenance: str = ""
    targetDerivedPaths: int = 0
    cutSetSize: int = 0
    pathsAnalyzed: int = 0
    pathsSevered: int = 0
    pathsUncuttable: int = 0
    fixes: list[MitigationFix] = field(default_factory=list)
    pathCoverage: list[MitigationPathCoverage] = field(default_factory=list)
    notes: str = ""


# ── privilege-minimization.json (least privilege over the role model, #3377) ─
#
# `logic/privilege.py` (#2091) minimizes a role's grant set against the actions
# that role must keep performing. Nothing imported it, so "which grants are
# excessive" stayed an eyeball question even though p1's control-plane scan
# already records, per power, the guard that ties it to the role.


@dataclass
class RoleGrant:
    """One capability a role holds, and whether an observed path requires it."""

    capability: str = ""
    #: The modifier or role check that attributes the capability to this role
    #: (``onlyOwner``, ``onlyRole(MINTER_ROLE)``). Empty means no code path was
    #: found that requires *this* role for it.
    enforcedBy: str = ""
    needed: bool = False
    #: What the capability reaches: ``value`` | ``freeze`` | ``brick`` |
    #: ``upgrade``, from the p2 privilege matrix plus the upgrade name test.
    blastRadius: list[str] = field(default_factory=list)
    instant: bool = False
    timelocked: bool = False


@dataclass
class ExcessiveGrant:
    """A capability a role holds that no observed path requires, with its reach."""

    id: str = ""                                        # LP-###
    role: str = ""
    capability: str = ""
    blastRadius: list[str] = field(default_factory=list)
    #: 3 = reaches value or upgrade, 2 = can freeze or brick, 1 = neither.
    blastRank: int = 0
    instant: bool = False
    timelocked: bool = False
    rationale: str = ""


@dataclass
class RoleMinimization:
    """The least-privilege result for one role."""

    role: str = ""
    trustLevel: str = ""
    #: ``code-enforced`` when at least one of the role's powers carries a guard,
    #: ``declared-only`` when none does. A declared-only role cannot be minimized
    #: (nothing observed requires any of its grants), so its whole grant set would
    #: otherwise read as excessive, which is a detection gap and not a finding.
    evidence: str = ""
    grantedCount: int = 0
    neededCount: int = 0
    grants: list[RoleGrant] = field(default_factory=list)
    overBroad: list[str] = field(default_factory=list)
    removableEscalation: list[str] = field(default_factory=list)
    isLeastPrivilege: bool = False
    note: str = ""


@dataclass
class PrivilegeMinimization(_Artefact):
    """Least-privilege minimization over the p1/p2 role and capability model (#3377).

    ``status`` is ``skipped`` when the control-plane scan produced no actor, so an
    empty excess list means "every grant is code-enforced" and never "nobody
    looked".
    """

    status: str = "run"                                 # run | skipped
    skippedReason: str = ""
    #: Why no excess could be computed, when none could. The gate is a
    #: file-presence check and `threat-model.json` is always present by the time
    #: this runs; what is missing is its `privilegeMatrix` KEY, which
    #: `threat_outputs` writes afterwards. (#3569)
    coverageLimitation: str = ""
    rolesAnalyzed: int = 0
    roles: list[RoleMinimization] = field(default_factory=list)
    excessiveGrants: list[ExcessiveGrant] = field(default_factory=list)
    #: Roles whose every power is declared rather than code-enforced. Their
    #: grants are UNKNOWN, not excessive.
    unverifiedRoles: list[str] = field(default_factory=list)
    notes: str = ""


# ── review-allocation.json (review effort under a budget, #3378) ────────────
#
# `logic/review_allocation.py` (#2094) is an exact 0/1 knapsack over the review
# lanes. Nothing imported it, so the review plan said WHAT to review and no tool
# said how much of a finite budget each locus gets.


@dataclass
class AllocatedLocus:
    """One review-queue locus, its risk weight, its cost, and whether it is funded."""

    entryPoint: str = ""                                # joins ReviewQueueEntry.entryPoint
    priority: int = 0
    risk: int = 0
    hours: int = 0
    #: ``risk / hours``. Reported because it is what makes the allocation
    #: readable: the funded set is the high-density head of the queue.
    riskDensity: float = 0.0
    funded: bool = False
    #: The primary lane: what the knapsack groups by and what ``laneBudget``
    #: attributes hours to, so the hours still sum to the budget.
    lane: str = ""
    #: Every lane this locus belongs to, most specific first. A ``settleAuction``
    #: is simultaneously an MEV locus, an accounting locus and a reentrancy
    #: locus; routing returned one string on the first keyword match, so it was
    #: filed under exactly one. Multi-lane loci are the norm. (#3413)
    lanes: list[str] = field(default_factory=list)
    #: Why the risk weight is what it is, one phrase per contribution. An
    #: unexplained weight is a number the reviewer cannot argue with.
    drivers: list[str] = field(default_factory=list)
    #: The typed-model answers that routed this locus and scored it, each with
    #: its decision id and the keyword answer as ``heuristicValue``. Empty, and
    #: so absent from the artifact, when the model is off. (#3802, #3810)
    jev: dict = field(default_factory=dict)


@dataclass
class LaneBudget:
    """The funded hours and risk that roll up to one review lane."""

    lane: str = ""
    hours: int = 0
    loci: int = 0
    risk: int = 0


@dataclass
class LaneCoverage:
    """How much of one p4 review lane the allocation actually covers.

    Emitted for **every** lane, including the ones that got nothing. The
    allocation report used to look complete because every locus was placed
    somewhere, so a lane at zero was invisible — and on a real engagement
    reentrancy-composition and spec-conformance each got zero on a target whose
    worst bugs live in exactly those two lanes. (#3413)
    """

    lane: str = ""
    #: Loci that carry this lane at all (primary or secondary).
    loci: int = 0
    #: Of those, how many the budget funded.
    funded: int = 0
    #: Loci for which this is the primary lane, i.e. the ones whose hours
    #: ``laneBudget`` attributes here.
    primaryLoci: int = 0


@dataclass
class ReviewAllocation(_Artefact):
    """Risk-weighted review-effort allocation under a time budget (#3378).

    ``status`` is ``skipped`` when the review queue is empty, so an empty
    allocation is never mistaken for "nothing needs reviewing".
    """

    status: str = "run"                                 # run | skipped
    skippedReason: str = ""
    budgetHours: int = 0
    hoursAllocated: int = 0
    hoursUnallocated: int = 0
    lociTotal: int = 0
    lociFunded: int = 0
    riskTotal: int = 0
    riskCovered: int = 0
    #: ``riskCovered`` over ``riskTotal``, 0..1.
    riskCoverage: float = 0.0
    allocations: list[AllocatedLocus] = field(default_factory=list)
    laneBudget: list[LaneBudget] = field(default_factory=list)
    #: Every p4 lane and how much of it is covered, including the lanes at zero.
    laneCoverage: list[LaneCoverage] = field(default_factory=list)
    #: The lanes that received no funded locus. An absence a reader can see is
    #: one they can question. (#3413)
    unfundedLanes: list[str] = field(default_factory=list)
    deferred: list[str] = field(default_factory=list)
    #: Set when the budget or the queue was clamped before the solve. The
    #: allocation is then over a subset, which a reader must be told.
    coverageLimitation: str = ""
    notes: str = ""


@dataclass
class ExternalStateDependency:
    """A single external state read that a function depends on."""
    file: str = ""
    function: str = ""
    externalCall: str = ""
    dependencyType: str = ""
    inTxManipulable: bool = False
    validationFound: bool = False
    # Temporal axis: "in-tx" (spot/flash-loan manipulable), "cross-block"
    # (needs multi-block protection: TWAP / commit-reveal / staleness), or
    # "validated" (a multi-block/staleness guard was found near the call site).
    temporalWindow: str = ""
    multiBlockProtected: bool = False
    risk: str = ""
    note: str = ""
    #: Typed-model answers for the type, temporal window, validation and
    #: risk, each beside the regex value as ``heuristicValue``. Empty with the
    #: model off. (#3746)
    jev: dict = field(default_factory=dict)


# ── adversary-hypotheses.json (Phase 2.1.7) ─────────────────────────────────
#
# Decision-support / hypothesis-generation for the class-22 rows that resist a
# closed-form inequality: collusion/cartel (22.3), sybil (22.6), principal-agent
# (22.8). Auction/mechanism gaming (22.9) is owned by the equilibrium solver and
# is deliberately absent here. Each entry is a "check this" — a ranked candidate
# deviation strategy with a review pointer — never a green proof.


@dataclass
class AdversaryHypothesis:
    id: str = ""
    lens: str = ""                       # collusion | sybil | principal-agent
    bugClass: str = ""                   # 22.3 | 22.6 | 22.8
    actors: list[str] = field(default_factory=list)
    strategy: str = ""
    preconditions: list[str] = field(default_factory=list)
    # Estimated extractable profit as a fraction of at-risk value [0,1], and the
    # likelihood the preconditions hold [0,1]. ``score = estProfit x plausibility``
    # is the ranking key; the top-k are emitted. Quantifiable (high-estProfit)
    # entries additionally hand off to the profitability ledger / incentive-sim
    # harness via ``reviewRef``.
    estProfit: float = 0.0
    plausibility: float = 0.0
    score: float = 0.0
    reviewRef: str = ""                  # routing pointer into the 4.5 review lane
    rationale: str = ""
    confidence: str = "candidate"
    source: str = ""                     # "" deterministic | "llm"
    #: The typed-model answers per precondition that set ``plausibility``,
    #: beside the formula value. Empty with the model off. (#3787)
    jev: dict = field(default_factory=dict)


@dataclass
class AdversaryHypotheses(_Artefact):
    status: str = "planned"              # planned | run
    lensesEvaluated: int = 0
    topK: int = 0
    hypotheses: list[AdversaryHypothesis] = field(default_factory=list)
    notes: str = ""


@dataclass
class ThreatModel(_Artefact):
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
    attackTrees: list[AttackTree] = field(default_factory=list)
    externalStateDependencies: list[ExternalStateDependency] = field(default_factory=list)
    #: What the phase actually DECIDED, as opposed to what it emitted. Phase 5
    #: closes on a property tally and that is why its result is trustworthy;
    #: Phase 2 closed on a tool tally, so "53 trust boundaries" and "121
    #: hypotheses" read as work when 0 boundaries carried a stated assumption
    #: and every attack tree came from a template. Populated by
    #: :func:`~audit_core.phases.p2_threat_modeling.threat_outputs.substance_tally`.
    #: (#3313)
    substance: dict = field(default_factory=dict)
    notes: str = ""
    #: Typed-model records that belong to no single row, keyed by the producer
    #: concern (``filteredDependencies``, ``suppressedAssumptions``): what the
    #: model kept OUT of a list, with the decision id that did it, so nothing is
    #: dropped silently. Empty, and so absent, with the model off. (#3742)
    jev: dict = field(default_factory=dict)


# ── invariants.json ────────────────────────────────────────────────────────

@dataclass
class InvariantEntry:
    id: str = ""
    description: str = ""
    category: str = ""
    related: list[str] = field(default_factory=list)
    confidence: str = ""  # e.g. high | medium | low (LLM-derived); "" = deterministic
    source: str = ""  # provenance, e.g. "llm"; "" = deterministic extraction
    # A formal, machine-checkable boolean expression over the deployed ``target``
    # (e.g. ``target.totalAssets() >= target.totalDebt()``), populated at p2 and
    # auditor-editable, that p5 compiles into a real ``assert``/``invariant`` body
    # instead of a non-asserting ``// TODO`` stub. Empty when only prose is
    # available (the auditor fills it in). Carrying this field first-class — rather
    # than relying on a description that happens to be checkable (#1254) — is what
    # lets p6/p8/coverage report machine-checked vs descriptive-only. (#1308)
    expression: str = ""
    # The surface syntax of ``expression``: ``solidity`` (default, asserted
    # directly and rewritten by the Certora/Scribble generators), ``scribble`` or
    # ``cvl``. Trailing/optional so existing artefacts stay valid. (#1308)
    expressionLang: str = "solidity"
    # How this invariant came to exist: ``derived`` from the target's own
    # fingerprint / value-flow / actors, or ``template`` boilerplate emitted for
    # a protocol class. The two were indistinguishable in ``invariants.json``, so
    # seven ERC-4626 invariants on a target with no 4626 surface read exactly
    # like the ones reconstructed from its code, and the contamination
    # propagated into `design_model_check`'s state variables. A reviewer and
    # every downstream consumer can now tell reconstructed intent from
    # boilerplate. (#3410)
    origin: str = ""
    #: Typed-model answers about this entry: whether its template applies to
    #: this target (#3815), whether its actor is corroborated and its power is
    #: a member and how risky (#3821), whether its expression states its
    #: description (#3828). Each carries a decision id; empty, and so absent,
    #: when the model is off.
    jev: dict = field(default_factory=dict)


@dataclass
class Invariants(_Artefact):
    accounting: list[InvariantEntry] = field(default_factory=list)
    authorization: list[InvariantEntry] = field(default_factory=list)
    lifecycle: list[InvariantEntry] = field(default_factory=list)
    economic: list[InvariantEntry] = field(default_factory=list)
    #: Set when the per-actor power cap truncated the authorization set. An
    #: uncapped-looking list that silently dropped 41 of 68 powers reads as the
    #: complete set; mythril's target cap already records its own limit this
    #: way. (#3313)
    coverageLimitation: str = ""
    #: The typed-model template gate (#3815): every template block's answer,
    #: the blocks it rejected (restorable by hand), and the powers the 25-cap
    #: cut with their risk Score (#3821). Absent when the model is off.
    jev: dict = field(default_factory=dict)


# ── invariants-consolidated.json ────────────────────────────────────────────
# The pipeline states the protocol's invariants in four artefacts across three
# phases and nothing merged them, so p5 read one of the four and threw away the
# two best-evidenced. This is the single merge point. (#3312)


@dataclass
class ConsolidatedInvariant:
    """One invariant, merged across every artefact that stated it."""

    id: str = ""
    description: str = ""
    category: str = ""
    #: A boolean expression over the deployed ``target``. Empty until somebody
    #: authors one; that emptiness is the reason p5 asserts nothing, so it is
    #: reported rather than inferred (see ``coverage.machineCheckable``).
    expression: str = ""
    expressionLang: str = "solidity"
    #: How the property is known: ``proven-violable`` | ``hand-recorded`` |
    #: ``source-derived`` | ``policy``. Ranked, and a merge keeps the best.
    evidence: str = ""
    #: Every artefact that stated this property: ``{artifact, id, evidence}``.
    sources: list[dict] = field(default_factory=list)
    #: Structured operands the upstream artefact carried, e.g. p2's
    #: ``["factory", "unPauseMarket (contracts/RCTreasury.sol)"]`` for an
    #: authorisation property. Dropping these forced downstream to regex the
    #: prose instead, which misfires ("the intended holders" read as a role).
    related: list[str] = field(default_factory=list)
    #: Ghost-accessor implementations a finding-derived expression needs on the
    #: handler. Carried so the suite can emit them rather than reference
    #: accessors nothing defines.
    handlerAccessors: list[str] = field(default_factory=list)
    sourceCount: int = 0
    locus: str = ""
    #: The PoC that demonstrates the violation, for ``proven-violable`` entries.
    #: A ready-made regression test — the fix must make this one pass.
    witness: str = ""
    machineCheckable: bool = False
    #: Typed-model answers: the in-tier ``priority`` Score and any
    #: ``sameProperty`` merge proposals (#3731). Absent when the model did not run.
    jev: dict = field(default_factory=dict)


@dataclass
class ConsolidatedInvariants(_Artefact):
    invariants: list[ConsolidatedInvariant] = field(default_factory=list)
    totalCandidates: int = 0
    deduped: int = 0
    byEvidence: dict = field(default_factory=dict)
    bySource: dict = field(default_factory=dict)
    coverage: dict = field(default_factory=dict)
    #: Upstream artefacts deliberately not adopted, with the reason. Padding the
    #: count with environmental assumptions would repeat the failure this
    #: artefact exists to expose.
    excluded: list[dict] = field(default_factory=list)
    notes: str = ""


# ── reference-differential.json ─────────────────────────────────────────────
# The reference-implementation differential (#3371): the target's own arithmetic
# re-implemented independently in exact Python, run over the same inputs, and
# diffed. The oracle is the OTHER implementation, so this needs no invariant —
# which is why it reaches the nonlinear and rounding math the whole invariant
# derivation stack structurally cannot (Karr, zone and octagon are all linear).


@dataclass
class MathFragment:
    """One side-effect-free numeric function worth cross-checking."""

    name: str = ""
    paramTypes: list[str] = field(default_factory=list)
    returnType: str = ""
    #: How much arithmetic the function does, which is what orders the fragment.
    mathScore: int = 0
    rationale: str = ""


@dataclass
class ReferenceDivergence:
    """One input where the on-chain math and the exact reference disagree."""

    function: str = ""
    args: list[int] = field(default_factory=list)
    onchain: int = 0
    reference: int = 0
    delta: int = 0
    #: ceil / floor, relative to the exact reference — the rounding direction.
    direction: str = ""
    #: Who the function's value credits, from rounding_scan's own classifier.
    credits: str = ""
    favoursCaller: bool = False
    note: str = ""
    #: A concrete argument tuple that reproduces the divergence: a p6 PoC seed.
    pocSeed: str = ""
    #: The typed-model ``credits`` answer from the function body, with the
    #: name-based classification as its heuristicValue (#3784). The measured
    #: values above are never touched by it. Absent when the model did not run.
    jev: dict = field(default_factory=dict)


@dataclass
class MathLibraryCheck:
    """One library function, run against exact arithmetic.

    ``inputsRun: 0`` means that nothing was compared. ``reverted`` is a count and not
    a problem, because a library may refuse an input by design.
    """

    function: str = ""
    library: str = ""
    file: str = ""
    line: int = 0
    inputsRun: int = 0
    reverted: int = 0
    problems: list[dict] = field(default_factory=list)
    #: Why the name does not say what this function computes, where it does not.
    notComparable: str = ""


@dataclass
class ReferenceDifferential(_Artefact):
    """Reference-implementation cross-check of a target's arithmetic (#3371).

    ``scaffolded`` is the honest middle state: the vector harness and the Python
    reference stub exist, and until the reference is authored NOTHING has been
    compared. Reporting that as "no divergence" would be the loudest false green
    in the lane.
    """

    status: str = "scaffolded"        # run | scaffolded | no-target
    targetContract: str = ""
    #: The contract the caller ASKED for, echoed however selection resolved. An
    #: unmatched name used to leave `targetContract: ""` and a codebase-wide
    #: N/A, so the mistake was unrecoverable from the artefact alone. (#3595)
    requestedTarget: str = ""
    fragment: list[MathFragment] = field(default_factory=list)
    #: Functions deliberately not cross-checked, each with the reason — a
    #: side-effecting function is not something a pure reference can be an
    #: oracle for, and dropping it silently would hide a whole class from view.
    outOfFragment: list[dict] = field(default_factory=list)
    suite: str = ""
    referenceStub: str = ""
    vectorsCaptured: int = 0
    referenceResults: int = 0
    divergences: list[ReferenceDivergence] = field(default_factory=list)
    pocSeeds: list[str] = field(default_factory=list)
    campaign: dict = field(default_factory=dict)
    #: Functions of math libraries whose exact result is known without a reference
    #: anybody has to write.
    libraries: list[MathLibraryCheck] = field(default_factory=list)
    librarySkippedReason: str = ""
    skippedReason: str = ""
    # The producer passes `notes=` on three of its return paths and the renderer
    # reads it, but the field was never declared — so every one of those paths
    # raised `TypeError: unexpected keyword argument 'notes'` and the whole
    # `TestShell` suite failed from the day #3371 landed. The field is the one
    # carrying "nothing was compared; this is 'not applicable', not 'clean'",
    # which is the distinction this artefact exists to make. (#3371)
    notes: str = ""


# ── temporal-invariants.json ────────────────────────────────────────────────
#
# The design-level model checker verifies temporal properties on the abstract
# model; nothing asked whether the *code* satisfies the same properties. That
# design-vs-code gap is #3355. This artefact carries each design-level property
# lowered to something the p5 harness can run: a ground assertion when the
# predicate binds to public accessors, a handler-maintained aggregate when the
# temporal operator cannot go inline, and an explicit review route when the
# predicate is prose. Nothing is marked verified here — the design-level verdict
# travels on `designStatus`, and whether the implementation agrees is the open
# question the harness answers.


@dataclass
class TemporalInvariant:
    """One design-level temporal property lowered to a code-level candidate."""

    id: str = ""
    #: The `modelcheck.properties` property this came from. The vocabulary is
    #: reused rather than re-invented so a design-level verdict and a code-level
    #: one can be compared instead of merely coexisting.
    designProperty: str = ""
    #: safety | liveness | deadlock | reachability | escape | conformance
    kind: str = ""
    designFormula: str = ""
    #: What the design-level checker said: holds | violated | skipped | error.
    #: `skipped` is the normal case with no checker binary installed.
    designStatus: str = "skipped"
    description: str = ""
    #: A ground Solidity predicate over `target`, and ONLY when every identifier
    #: in the design predicate binds to a real public accessor. An expression
    #: that does not bind breaks the harness build for the whole repository, so
    #: an unbindable predicate is carried with no expression instead. (#3301)
    expression: str = ""
    expressionLang: str = "solidity"
    #: assertion | fuzz | formal | review — which p5 lane can take it.
    route: str = "review"
    #: model-verified (the design-level checker held it) | design-stated.
    evidence: str = "design-stated"
    #: The handler-maintained ghost a temporal form needs, as a recipe: the
    #: harness owns the handler, this owns what the handler must maintain.
    aggregate: str = ""
    machine: str = ""
    state: str = ""
    notes: str = ""


@dataclass
class TemporalInvariants(_Artefact):
    """Output of the p5 design-to-code temporal lowering."""

    status: str = "run"              # run | skipped
    skippedReason: str = ""
    invariants: list[TemporalInvariant] = field(default_factory=list)
    totalProperties: int = 0
    byRoute: dict = field(default_factory=dict)
    #: CLAIMED, not verified: an expression exists. Whether it binds and compiles
    #: against this target is decided by invariant_suite.
    machineCheckableClaimed: int = 0
    modelVerified: int = 0
    notes: str = ""


# ── invariant-suite.json ────────────────────────────────────────────────────
# What the consolidated invariants compiled into. Replaces gen_invariants,
# which emitted one unimplemented stub per property and encoded 0 of 2705
# across ten engagements. (#3313)


@dataclass
class InvariantSuiteFile:
    path: str = ""
    engine: str = ""          # foundry | echidna | halmos | regression
    properties: int = 0


@dataclass
class InvariantSuite(_Artefact):
    #: ``generated`` or ``no-encodable-properties``. The second writes no
    #: Solidity at all: a harness of unimplemented bodies reads as coverage
    #: while asserting nothing, which is the failure this replaces.
    status: str = ""
    consolidatedTotal: int = 0
    encoded: int = 0
    #: Every entry that earned no harness function, with the reason.
    skipped: list[dict] = field(default_factory=list)
    files: list[InvariantSuiteFile] = field(default_factory=list)
    properties: list[dict] = field(default_factory=list)
    #: Properties a PoC already proved false — emitted as a fix-branch gate,
    #: and expected to FAIL on the audited commit.
    regressionProperties: int = 0
    #: Properties that were encoded AND whose harness compiled. This is the
    #: number to quote: `encoded` alone is a claim, and `machineCheckable`
    #: upstream is only "a template produced a string" — #3301 recorded
    #: `encodableInvariants: 1` when the true figure was 0.
    verifiedProperties: int = 0
    targetType: str = ""
    testDir: str = ""
    #: True when `forge build` was actually run against the emitted harness and
    #: passed. The generator compiles what it wrote because the files land in
    #: the target's own test tree, where a build error breaks every other test.
    #: **Never true for a build that did not happen** -- read `buildStatus`,
    #: which is the field with three states instead of two. (#3745)
    buildVerified: bool = False
    #: `verified` / `failed` / `not-attempted`. The compile check declines to
    #: run when there is no `forge` and when the target has no `foundry.toml`
    #: (a `forge build` in a non-Foundry tree fails for reasons that have
    #: nothing to do with the harness), and that third state used to be
    #: reported as `buildVerified: true` with an empty `buildError` -- so on a
    #: Hardhat monorepo the artefact claimed a verified build for five
    #: generated files that nothing had compiled and nothing could compile.
    #: "Not attempted" is not "passed"; it is the operator's cue that the
    #: emitted suite is unchecked source. (#3745)
    buildStatus: str = "not-attempted"
    #: Why the compile check did not run, when `buildStatus` is
    #: `not-attempted`. Empty in the other two states.
    buildNotAttemptedReason: str = ""
    buildError: str = ""
    #: Properties that encoded into real assertion bodies and were then thrown
    #: away because the harness did not compile. Non-zero means the phase LOST
    #: checkable properties — the loudest number in this artefact, and the one
    #: that has to be read as a failure rather than as a status. On a 0.6.12
    #: target this silently sat at 24 while `status: "compile-failed"` read as
    #: routine: the properties were sound and a hardcoded forge-std import was
    #: the only thing wrong. (#3348)
    lostProperties: int = 0
    #: One row per property solc rejected: ``{id, state, attempts, expression,
    #: error, …}``. ``state: repairable`` is what ``prepare_invariant_repairs``
    #: asks about; the other states are final. (AUDIT-211)
    repairs: list[dict] = field(default_factory=list)
    #: The survival gate: ``{status, floor, attempted, survived, survivalRate,
    #: repairsOpen, dropped, maxAttempts}``. ``not-run`` when there was no forge
    #: or no Foundry project, so nothing was compiled. (AUDIT-211)
    compileGate: dict = field(default_factory=dict)
    #: Where a non-compiling harness was preserved. "Lost" used to mean
    #: unlinked: 19 encoded properties were written nowhere before deletion, so
    #: they could not be repaired or even read. Taking the harness out of the
    #: target's test tree is right -- a build error there breaks every other
    #: test in the workspace -- but it belongs under the audit output with its
    #: build error, not in the bin. (#3484)
    quarantinePath: str = ""
    #: What ``invariant-discharge.json`` decided about the candidate pool:
    #: ``{status, skippedReason, considered, droppedCount, prioritisedCount,
    #: decisions[]}``. Discharge already classified every machine-checkable
    #: candidate as tautology / contradiction / contingent, but nothing consumed
    #: the verdict, so a candidate the solver had proven vacuous was still fuzzed
    #: — wasted budget and a false green. ``decisions[].verdictId`` is the join
    #: back onto the discharge verdicts, which ``doctor`` checks resolves. (#3369)
    dischargeGate: dict = field(default_factory=dict)
    #: ``{kind: count}`` over ``skipped``. "descriptive only" used to be one
    #: label over two populations needing opposite treatment: 66 design-level
    #: model statements (correctly not assertable) and 20 hand-recorded Phase-4
    #: properties about the code (a real coverage hole, and on that run they
    #: held the encodable forms of four confirmed findings). An auditor who
    #: trusts one label discards both. (#3705)
    skippedByKind: dict = field(default_factory=dict)
    #: ``[{id, guard}]`` — properties emitted with a non-triviality guard
    #: because they short-circuit (``A == 0 || P``). Against a fresh fixture the
    #: left disjunct holds, so ``P`` is never evaluated and the property reports
    #: green having asked nothing. The guard makes that state say NOT EVALUATED.
    #: (#3705)
    vacuityGuards: list[dict] = field(default_factory=list)
    #: True while the suite is abstract and the generated concrete subclass
    #: still reverts in ``_deployTarget()``. **A pending binding means the
    #: properties have not run.** ``buildVerified`` says the Solidity compiled,
    #: which is a different and much weaker claim: on the reference run the
    #: three encoded properties sat in an abstract contract no subclass
    #: instantiated, so `forge test` ran them zero times while the artefact
    #: reported ``buildVerified: true``. (#3705)
    pendingBinding: bool = False
    boundContract: str = ""
    #: Whether this lane decided anything, read by the closure ledger. A suite
    #: that encoded nothing, lost everything to a compile failure, or is still
    #: unbound has produced no verdict about the target, and an absence of
    #: violations from it is UNKNOWN rather than clean. Reported, never gating:
    #: the phase still closes, it just no longer closes *clean*. (#3705)
    decided: bool = True
    undecidedReason: str = ""
    notes: str = ""


# ── expected-policies.json ──────────────────────────────────────────────────
#
# The hardest bug class is code that is internally consistent and plausible but
# wrong relative to *intent* — the reward is distributed on the wrong basis, the
# loss allocated to the wrong party, the fee routed to the wrong sink. A detector
# finds smells; a careful reader finds missing checks; neither finds an
# implementation that faithfully realises the *wrong policy*. The only handle on
# it is the intent the developers wrote down (NatSpec, docs, inline TODOs). This
# artefact reconstructs that intent as a structured, function-keyed list of
# *expected policies* so the p4 spec-conformance lane can diff each one against
# the implementation. (#1979)


@dataclass
class ExpectedPolicy:
    id: str = ""
    # natspec | doc | comment-todo — where the intent statement was found.
    source: str = ""
    # file:line, or a bare function name when the source is project-level prose.
    locus: str = ""
    function: str = ""       # the function the policy governs, when identifiable
    #: For a ``doc`` policy, the declared functions whose names overlap the
    #: sentence, best first; ``function`` is the first. A doc policy used to
    #: carry no function at all, so ``policy_targets`` could never route it to
    #: the spec-conformance lane. (#3911)
    candidateFunctions: list[str] = field(default_factory=list)
    statement: str = ""      # the intended behaviour, in the authors' own words
    # reward-basis | loss-allocation | fee-routing | access-intent | behavioral —
    # the first three (and any statement naming value) are value-affecting, where a
    # divergence between intent and code is a fund-loss bug, so they are surfaced
    # first.
    category: str = "behavioral"
    valueAffecting: bool = False
    checkHint: str = ""      # what the reviewer should verify against the code
    #: Typed-model answers about a doc sentence: is it a policy, its category,
    #: whether it is value-affecting, and which function implements it, each
    #: with its decision id and the heuristic value beside it. Absent when the
    #: model is off. (#3832)
    jev: dict = field(default_factory=dict)


@dataclass
class ExpectedPolicies(_Artefact):
    status: str = "planned"          # planned | run
    policyCount: int = 0
    valueAffectingCount: int = 0
    policies: list[ExpectedPolicy] = field(default_factory=list)
    notes: str = ""


# ── design-model-check.json ─────────────────────────────────────────────────
#
# The design-level model-checking track (#2081 to #2108) was built, tested and
# then reachable from nothing: no MCP tool, no CLI subcommand, no phase. This is
# the artefact of its p2 entrypoint (#3362). It carries the extracted transition
# system, the temporal properties, whatever the checker said about them, and the
# two hand-offs that were the point of the track: a counterexample becomes a p6
# PoC seed, and a held invariant becomes a p5 seed tagged `model-verified`.
#
# `reachability` is the fairness-independent AG(EF exit) complement (#3363): it
# needs no binary, so it is the half that still answers on a machine with no
# model checker installed.


@dataclass
class DesignModelCheck(_Artefact):
    """Output of the p2 design-level model-checking pass."""

    #: ``degraded`` is the third state, for a model that ran but decides
    #: nothing: every action guard TRUE and every effect empty means no action
    #: can be disabled and none writes a state variable, so "violated: 0" is
    #: guaranteed a priori. An honest refusal beats a vacuous pass. (#3408)
    status: str = "run"              # run | skipped | degraded
    skippedReason: str = ""
    checker: str = ""                # logos | "" when absent
    model: dict = field(default_factory=dict)
    #: Which upstream artefact contributed each part of the model, and which were
    #: absent. A thin model because an upstream producer never ran is a different
    #: fact from a target with no surface, and only this separates them.
    modelSources: dict = field(default_factory=dict)
    #: Written spec file name to absolute path (TLA+, Quint, interleaving).
    specs: dict = field(default_factory=dict)
    properties: list[dict] = field(default_factory=list)
    results: list[dict] = field(default_factory=list)
    scenarios: list[dict] = field(default_factory=list)
    reachability: list[dict] = field(default_factory=list)
    #: Leads, not proven findings: the machine is an abstraction of the code, so
    #: a reviewer still confirms the guard is unsatisfiable rather than unmodelled.
    permanentLockLeads: list[dict] = field(default_factory=list)
    reachabilityCorroboration: list[dict] = field(default_factory=list)
    pocSeeds: list[dict] = field(default_factory=list)
    verifiedInvariants: list[dict] = field(default_factory=list)
    violatedInvariants: list[str] = field(default_factory=list)
    summary: dict = field(default_factory=dict)
    notes: str = ""


# ── static-analysis.json ──────────────────────────────────────────────────

@dataclass
class StaticAnalysisFinding:
    detector: str = ""
    # Canonical severity — one of Critical/High/Medium/Low/Informational (or ""
    # when the tool emitted none). Every runner routes its native label through
    # ``_normalize_severity`` so findings are comparable across tools. (#1030)
    severity: str = ""
    # The tool's original, un-normalized severity label (e.g. semgrep "ERROR",
    # wake "Warning", solhint "error"), retained for traceability. (#1030)
    rawSeverity: str = ""
    file: str = ""
    line: int = 0
    description: str = ""
    confidence: str = ""
    #: The other lines of a finding that stands for several places in one
    #: contract; ``line`` is the first.
    otherLines: list[int] = field(default_factory=list)
    #: True when the detector that produced this row has no source anchor to
    #: give, so `file` / `line` are empty because there is nothing to put in
    #: them. Slither's `solc-version` is the canonical case: it emits
    #: ``elements: []`` because "solc-0.4.18 is outdated" is a property of the
    #: compilation unit, not of a file. `validate` errors on an empty `file`
    #: (#2693) — correctly, since a finding an auditor cannot locate is one
    #: they cannot review — and had no way to tell that class apart from a
    #: parser that dropped an anchor the tool did supply. The producer knows
    #: which it is, so it says so here rather than leaving the validator to
    #: guess from an empty string, and rather than the parser fabricating a
    #: path. Only ever set from an anchorless tool payload; a parser that
    #: cannot find the mapping it expected must NOT set it. (#3707)
    projectLevel: bool = False


@dataclass
class StaticAnalysisRun:
    tool: str = ""
    command: str = ""
    pathFilters: list[str] = field(default_factory=list)
    findings: list[StaticAnalysisFinding] = field(default_factory=list)
    # Process exit code of the underlying tool (None = not recorded). A non-zero
    # code means the tool errored (e.g. a project that will not compile), which is
    # distinct from a clean run that simply found nothing. (#1027)
    returnCode: int | None = None
    status: str = "ok"     # ok | error | skipped
    error: str = ""        # short failure detail when status == error
    #: Why the run decided nothing — a timeout, an unrunnable binary, or a
    #: signal death (an OOM kill or a segfault). Empty means the tool ran to
    #: completion, so zero findings is a real zero.
    #:
    #: Without this a killed analyzer was indistinguishable from a clean scan.
    #: Under a memory cap, solhint died on a node WASM OOM and semgrep
    #: segfaulted; both were folded as `0 findings` with no reason recorded, and
    #: re-running them uncapped recovered 4,633 findings. `runner.run` has
    #: stamped the signal since #2887 — the analyzers just never read it. (#3348)
    skippedReason: str = ""
    # What the run did NOT cover, when it analysed less than the in-scope set.
    # Mythril self-caps at a target count and logged the truncation to stderr
    # only, so the artefact recorded "mythril → 0 findings" for a pass that saw a
    # third of the target — indistinguishable from a clean run over all of it.
    # On one engagement the 21 skipped files were the entire oracle package,
    # where every High lived. (#3280)
    coverageLimitation: str = ""
    analysedTargets: int | None = None
    totalTargets: int | None = None

    def __post_init__(self) -> None:
        """A skipped run always states why, without every call site repeating it.

        Six producers built a ``status="skipped"`` run with a good explanation in
        ``error`` and nothing in ``skippedReason`` — so a reader looking for the
        field the rest of the pipeline uses found it empty and read the run as an
        unexplained zero. CodeQL was the clearest case: it correctly reports that
        no Solidity extractor exists, and that reason was invisible under the
        name anyone would grep for. Mirroring it here makes the invariant hold
        for future producers too. (#3348)

        Extended to ``status="error"`` for the same reason: four of ten wrapped
        analyzers finished with ``status: "error"``, 0 findings and
        ``skippedReason: ""`` on a cleanly-building target, so the one field the
        phase reconciliation, the coverage dashboard and the report's degradation
        section read said nothing at all. The diagnostic existed — in ``error``,
        which none of them read. One field now answers "did this tool decide
        anything?" for every non-``ok`` status, and ``error`` keeps the raw text.
        (#3414)
        """
        if self.status != "ok" and not self.skippedReason:
            self.skippedReason = self.error or (
                f"the run ended with status {self.status!r} and produced no "
                f"findings, with no diagnostic on either stream. This is "
                f"UNKNOWN, not clean"
            )


@dataclass
class SharedStateConflict:
    slot: str = ""
    guardedWriters: list[str] = field(default_factory=list)
    unguardedWriters: list[str] = field(default_factory=list)
    risk: str = ""
    note: str = ""


@dataclass
class CrossContractGap:
    contractA: str = ""
    contractB: str = ""
    sharedState: str = ""
    lockShared: bool = False
    risk: str = ""
    note: str = ""


@dataclass
class LockVulnerability:
    pattern: str = ""
    contract: str = ""
    function: str = ""
    risk: str = ""
    note: str = ""


@dataclass
class ReentrancyLockScope:
    lockType: str = ""
    lockScope: str = ""
    guarded: list[str] = field(default_factory=list)
    unguarded: list[str] = field(default_factory=list)
    sharedStateConflicts: list[SharedStateConflict] = field(default_factory=list)
    crossContractGaps: list[CrossContractGap] = field(default_factory=list)
    lockVulnerabilities: list[LockVulnerability] = field(default_factory=list)


@dataclass
class SorobanAuthFinding:
    pattern: str = ""
    contract: str = ""
    function: str = ""
    risk: str = ""
    note: str = ""


@dataclass
class SorobanAuthScope:
    guarded: list[str] = field(default_factory=list)
    unguarded: list[str] = field(default_factory=list)
    authFindings: list[SorobanAuthFinding] = field(default_factory=list)


@dataclass
class DegradedTool:
    """One analyzer that decided nothing, and why. (#3414)"""

    tool: str = ""
    status: str = ""        # error | skipped
    returnCode: int | None = None
    findings: int = 0
    reason: str = ""


@dataclass
class StaticAnalysis(_Artefact):
    runs: list[StaticAnalysisRun] = field(default_factory=list)
    customRuleSets: list[str] = field(default_factory=list)
    reentrancyLockScope: ReentrancyLockScope = field(
        default_factory=ReentrancyLockScope
    )
    sorobanAuthScope: SorobanAuthScope = field(
        default_factory=SorobanAuthScope
    )
    notes: str = ""
    # True when no scanner actually executed (every run absent/skipped or errored,
    # e.g. `--skip-tools` or no analyzer binary present). Lets downstream triage
    # distinguish an empty result caused by a degraded run from a genuinely clean
    # target, instead of reading "no runs" as "no leads". Default False =
    # backward-compatible. (#1279)
    degraded: bool = False
    #: Every tool that errored or skipped, with its one-line reason. ``degraded:
    #: true`` named nobody, so a reader had to walk 87 runs to find out what
    #: broke — and the phase summary showed "87 runs" with healthy-looking counts
    #: while 4 of the 10 heavyweight analyzers had decided nothing. (#3414)
    degradedTools: list[DegradedTool] = field(default_factory=list)
    #: How many of those actually CRASHED, as opposed to skipping cleanly. An
    #: absent binary and a traceback are different things and only the second
    #: makes coverage unknown, so a phase reconciliation can assert on this
    #: without re-deriving it from `degradedTools[].status`. (#3480)
    coverageUnknownTools: int = 0
    #: Findings dropped because their path is not the target: vendored
    #: dependencies, out-of-scope mocks, the auditor's own harness, and the
    #: pipeline's own generated copies. Recorded rather than merely dropped, so
    #: "we scanned only the target" is a checkable claim. (#3478, #3479)
    outOfScopeFindingsDropped: int = 0
    #: ``{excluded segment: count}`` behind that tally, so a future analyzer
    #: that reintroduces a leak shows up as a number rather than as silence.
    outOfScopeDropReasons: dict = field(default_factory=dict)
    #: Typed-model provenance: the per-file in-scope answers the drop filter
    #: read (row 3.3) and the protocol-category answers that activated custom
    #: rule categories (row 3.2). Empty when the model was not asked. (#3715)
    jev: dict = field(default_factory=dict)


# ── correlation.json (declarative triage promotion, #1987/#2018) ─────────────

@dataclass
class CorrelationEntry:
    """One finding's promotion decision + the ground facts that drove it."""

    id: str = ""
    decision: str = ""                             # promote | needs-review | blocked
    detector: str = ""
    file: str = ""
    #: The finding's line. ``apply_correlation`` joins a verdict to its triage
    #: row on ``(detector, file, line)``, and without this field every verdict
    #: was keyed at line 0, so none reached the row it was computed for and a
    #: ``blocked`` verdict suppressed nothing. (#3900)
    line: int = 0
    # Why-provenance: the leaf facts (e.g. ``always_promote_detector("...")``,
    # ``threat_review_lane("Vault.sol")``) the correlation rules fired on.
    why: list[str] = field(default_factory=list)
    #: The true-positive answer (row 3.14) that fed the ruleset, beside the
    #: file-stem-only verdict. Empty when no answer was on record. (#3822)
    jev: dict = field(default_factory=dict)


@dataclass
class Correlation(_Artefact):
    """Declarative cross-phase correlation / triage-promotion decisions (#1987)."""

    status: str = "run"                            # run | no-findings
    findingsAnalyzed: int = 0
    promoted: list[CorrelationEntry] = field(default_factory=list)
    needsReview: list[CorrelationEntry] = field(default_factory=list)
    blocked: list[CorrelationEntry] = field(default_factory=list)
    promotedCount: int = 0
    needsReviewCount: int = 0
    blockedCount: int = 0
    notes: str = ""


# ── taint.json (inter-procedural taint over Slither IR, #1988/#2018) ─────────

@dataclass
class TaintFlowRow:
    """A tainted value reaching a sink, with the facts along the path."""

    variable: str = ""
    sink: str = ""
    path: list[str] = field(default_factory=list)


@dataclass
class TaintScan(_Artefact):
    """Source→sink taint flows derived from Slither data-dependency IR (#1988)."""

    status: str = "run"                            # run | skipped
    tool: str = ""
    ran: bool = False
    # Populated (and status="skipped") when Slither is absent or --skip-tools —
    # graceful degradation, not a failure.
    skippedReason: str = ""
    flows: list[TaintFlowRow] = field(default_factory=list)
    flowCount: int = 0
    notes: str = ""
    #: Nodes in the Slither dependency graph the join ran against, and a sample
    #: of their names. Zero means NO name could have matched, whatever its form,
    #: so an unmatched sink is a graph problem rather than a naming one — the
    #: distinction `skippedReason` cannot make on its own, and the one an
    #: operator needs before rewriting arguments that were already correct.
    #: Computed since #3516 and dropped before it reached the artefact. (#3701)
    graphSize: int = 0
    graphSample: list[str] = field(default_factory=list)
    #: How the graph was obtained — the whole-project run, or the per-file union
    #: that a tree with no build config needs. (#3701)
    graphSource: str = ""
    #: The caller's source/sink names that the graph never contained, as
    #: ``{"sources": [...], "sinks": [...]}``.
    unmatchedNames: dict[str, list[str]] = field(default_factory=dict)
    #: What this run did not cover — an incomplete graph, or an absent
    #: inter-procedural fact set.
    coverageLimitation: str = ""


# ── solql.json (declarative detectors over the shape AST, #2067) ─────────────
#
# `logic/solql.py` ports three detectors (reentrancy, missing-access-control,
# unchecked-transfer) from bespoke regex to declarative queries over a semantic
# fact schema, and every result carries why-provenance. It was written, tested
# and imported by nothing, so the whole declarative detector layer was
# unreachable from any tool or subcommand. These models are the artefact the
# query layer now writes to. (#3367, #2067)


@dataclass
class SolqlDetection:
    """One function a SolQL std-library detector derived, with its provenance."""

    id: str = ""                                   # SOLQL-###
    detector: str = ""                             # solql.reentrancy | …
    function: str = ""                             # ``Contract.function``
    contract: str = ""
    file: str = ""
    line: int = 0
    severity: str = ""
    confidence: str = ""
    #: The EDB facts the rule fired on (``external("V.withdraw")``, …). A
    #: declarative detector's whole advantage over a regex is that it can say
    #: *why*, so dropping the provenance would leave only a worse regex.
    because: list[str] = field(default_factory=list)


@dataclass
class SolqlDetectorSummary:
    """Per-detector roll-up, so a detector that derived nothing stays visible."""

    detector: str = ""
    findings: int = 0
    functions: list[str] = field(default_factory=list)


@dataclass
class SolqlReport(_Artefact):
    """Declarative detector results over the SolQL fact schema (#2067).

    ``status`` is ``skipped`` when no in-scope Solidity was enumerated, because a
    query over zero facts derives zero rows and that is indistinguishable from a
    clean target unless the artefact says which one happened.
    """

    status: str = "run"                            # run | skipped
    skippedReason: str = ""
    filesAnalyzed: int = 0
    functionsAnalyzed: int = 0
    findingCount: int = 0
    detectors: list[SolqlDetectorSummary] = field(default_factory=list)
    findings: list[SolqlDetection] = field(default_factory=list)
    notes: str = ""


# ── negative-space.json (missing-mechanism family, #2071) ────────────────────
#
# `logic/negative_space.py` is the generic driver over the grown
# ``negative_space.dl`` family — the seven "a required mechanism is absent"
# conclusions. Nothing imported it, and the p1 producer that does reach the same
# ruleset (`value_flow_completeness`) feeds facts for only three of the seven, so
# `read_never_written`, `unguarded_sink`, `oracle_no_staleness` and
# `unpausable_mutation` were derived by the rules and surfaced nowhere. (#3367)
#
# `NegativeSpaceFinding` (the #1980 row above) is deliberately NOT reused: it is
# the value-flow-graph shape (inflows/outflows, policy-intent suppression) and
# carries no why-provenance, which is the one thing a declarative family adds
# over the imperative templates. Reusing it would have meant adding a `because`
# field to p1's artefact that p1's producer never populates.


@dataclass
class MissingMechanism:
    """One absent-mechanism defect, with the facts that (failed to) fire."""

    id: str = ""                                   # NS-###
    kind: str = ""                                 # stuck-value | unguarded-sink | …
    subject: str = ""                              # the storage node or function
    file: str = ""
    line: int = 0
    severity: str = ""
    confidence: str = "low"
    message: str = ""
    because: list[str] = field(default_factory=list)


@dataclass
class NegativeSpaceKindSummary:
    """Per-rule roll-up. A rule that derived nothing still gets a row, so
    "this shape was checked and is absent" reads differently from "this shape
    was never checked"."""

    kind: str = ""
    predicate: str = ""
    defects: int = 0


@dataclass
class NegativeSpaceReport(_Artefact):
    """The missing-check family, run over facts extracted from source (#2071).

    ``status`` is ``skipped`` when no in-scope Solidity was enumerated. The
    family is negation-as-failure, so an empty fact base derives an empty model:
    without the status a corpus that was never read would be reported as a target
    with no missing checks.
    """

    status: str = "run"                            # run | skipped
    skippedReason: str = ""
    filesAnalyzed: int = 0
    factCount: int = 0
    defectCount: int = 0
    kinds: list[NegativeSpaceKindSummary] = field(default_factory=list)
    defects: list[MissingMechanism] = field(default_factory=list)
    #: What this run could not decide. The family has no policy-intent input
    #: (#1979), so a deliberate burn or donation is reported as a stuck value
    #: here unless p1's intent-suppressed view is supplied.
    coverageLimitation: str = ""
    notes: str = ""


# ── recon.json ─────────────────────────────────────────────────────────────

@dataclass
class PreviousAudit:
    auditor: str = ""
    date: str = ""
    url: str = ""
    keyFindings: list[str] = field(default_factory=list)
    outOfScopeThenNowInScope: list[str] = field(default_factory=list)
    missedCategories: list[str] = field(default_factory=list)


@dataclass
class RelatedExploit:
    protocol: str = ""
    date: str = ""
    category: str = ""
    relevance: str = ""
    url: str = ""


@dataclass
class SpecDriftSources:
    readme: str = ""
    whitepaper: str = ""
    frontend: str = ""
    testAssumptions: str = ""
    deployedConfig: str = ""
    mismatches: list[str] = field(default_factory=list)


@dataclass
class SpecDriftItem:
    docSource: str = ""
    claim: str = ""
    actual: str = ""
    severity: str = ""
    location: str = ""
    #: The typed answer behind ``actual`` (honoured / violated / n/a /
    #: unknown) when the typed model wrote this entry. A lead for the
    #: spec-conformance lane, not a finding. (#3863)
    jev: dict = field(default_factory=dict)


@dataclass
class GitHistory:
    recentChanges: list[str] = field(default_factory=list)
    contributorCount: int = 0
    todoFixmeHack: list[str] = field(default_factory=list)


@dataclass
class Recon(_Artefact):
    previousAudits: list[PreviousAudit] = field(default_factory=list)
    relatedExploits: list[RelatedExploit] = field(default_factory=list)
    specDriftSources: SpecDriftSources = field(default_factory=SpecDriftSources)
    specDrift: list[SpecDriftItem] = field(default_factory=list)
    gitHistory: GitHistory = field(default_factory=GitHistory)
    activeBountyProgram: bool = False
    notes: str = ""


# ── Phase 1.9 — zk-provenance.json (ZK verifier-key / ceremony provenance) ──
# Mechanical build-and-diff for taxonomy row 16.6 (verifier-key / trusted-setup
# mismatch): recompile the circuit, regenerate the verifying key, and diff it
# against the VK constants embedded in the deployed verifier contract. Gated on
# the circom/snarkjs toolchain; when the toolchain or circuit sources are absent
# the harness degrades to "unknown" (never "clean"), mirroring the degradation-
# provenance guarantee. ``vkMatch`` / ``ceremonyVerified`` carry a bool once
# proven, else the string ``"unknown"``. (#1621)


@dataclass
class ZkProvenance(_Artefact):
    circuitHash: str = "unknown"
    regeneratedVkHash: str = "unknown"
    deployedVkHash: str = "unknown"
    vkMatch: bool | str = "unknown"
    ceremonyVerified: bool | str = "unknown"
    #: How many public signals the circuit has, and how many the deployed
    #: verifier declares. ``None`` means the side could not be determined —
    #: never 0, which is the positive claim that it has none.
    #:
    #: `vkMatch` proves the deployed KEY is this circuit's (#3219). It says
    #: nothing about whether the verifier reads the right NUMBER of public
    #: signals, and a verifier indexing `_pubSignals[3]` for a two-signal
    #: circuit passes the key diff clean while accepting a proof over inputs
    #: the caller chose. The two artefacts that would have shown it never met:
    #: this one held the circuit side, `precompile_crypto_scan`'s
    #: `zk-input-not-context-bound` the verifier side. (#3707)
    circuitPublicInputs: int | None = None
    verifierPublicInputs: int | None = None
    #: True when the two agree, False when they demonstrably disagree, and
    #: ``"unknown"`` when either side is undetermined. Degrades on the same
    #: terms as `vkMatch`: an infrastructure failure is not a verdict (#2944).
    publicInputMatch: bool | str = "unknown"
    degraded: bool = True
    notes: str = ""


# ── triage.json ───────────────────────────────────────────────────────────

@dataclass
class ConfirmedLead:
    detector: str = ""
    file: str = ""
    line: int = 0
    #: The source finding's severity, carried through the promotion. This is
    #: the field phase 4 sorts its queue on, and the promotion dropped it: 261
    #: of 261 confirmed leads arrived with no severity, so the "risk-ordered"
    #: queue was in whatever order the merge produced. The ranking information
    #: was in the row all along, in `matchesRiskCluster` and the prose reason —
    #: it just never reached the field the consumer reads. Empty means the
    #: producer had none, which is a different claim from null. (#3652)
    severity: str = ""
    matchesRiskCluster: str = ""
    reason: str = ""
    confidence: float = 0.0
    category: str = ""
    correlationGroup: str = ""
    llmReasoning: str = ""
    tool: str = ""   # reporting tool, for independent-corroboration checks (#1051)
    #: How often this detector's hits were near a finding in past audits, against
    #: chance (1.0). None without a history, or for a detector it does not know.
    pastLift: float | None = None
    #: Typed-model provenance (``audit_core.jev``): the true-positive answer
    #: (row 3.8) and every other p3 answer that fed this row, each beside the
    #: heuristic value it sits next to. Empty, and so absent from the artifact,
    #: when the model was not asked. (#3715)
    jev: dict = field(default_factory=dict)


@dataclass
class SuspiciousItem:
    detector: str = ""
    file: str = ""
    line: int = 0
    #: The source finding's severity. Promotion to a ConfirmedLead reads it
    #: from here, so dropping it at this hop is what left the confirmed queue
    #: with nothing to order on. (#3652)
    severity: str = ""
    reason: str = ""
    confidence: float = 0.0
    category: str = ""
    correlationGroup: str = ""
    llmReasoning: str = ""
    tool: str = ""   # reporting tool, for independent-corroboration checks (#1051)
    #: How often this detector's hits were near a finding in past audits, against
    #: chance (1.0). None without a history, or for a detector it does not know.
    pastLift: float | None = None
    #: Typed-model provenance (``audit_core.jev``): the true-positive answer
    #: (row 3.8) and every other p3 answer that fed this row, each beside the
    #: heuristic value it sits next to. Empty, and so absent from the artifact,
    #: when the model was not asked. (#3715)
    jev: dict = field(default_factory=dict)


@dataclass
class DismissedItem:
    detector: str = ""
    file: str = ""
    line: int = 0
    dismissalReason: str = ""
    llmReasoning: str = ""
    #: Typed-model provenance for the dismissal (rows 3.6, 3.8, 3.12, 3.13).
    #: Empty when the model was not asked. (#3715)
    jev: dict = field(default_factory=dict)


@dataclass
class ExtraReviewTarget:
    file: str = ""
    function: str = ""
    reason: str = ""


@dataclass
class Triage(_Artefact):
    confirmedLeads: list[ConfirmedLead] = field(default_factory=list)
    suspicious: list[SuspiciousItem] = field(default_factory=list)
    dismissed: list[DismissedItem] = field(default_factory=list)
    extraReviewTargets: list[ExtraReviewTarget] = field(default_factory=list)
    notes: str = ""
    # Carried from a degraded static-analysis input: True when the scanners did
    # not run and produced zero findings, so p4 reads the empty lead set as
    # "unknown / not analysed" rather than "no leads". Default False. (#1279)
    degraded: bool = False


# ── Known-exploit pattern matcher (Phase 3.2 extension) ──────────────────


@dataclass
class KnownExploitMatch:
    matchId: str = ""
    exploitName: str = ""
    exploitDate: str = ""
    protocol: str = ""
    lossUsd: str = ""
    bugClass: str = ""
    pattern: str = ""
    matchedArtifact: str = ""
    matchedDetail: str = ""
    confidence: str = ""  # high | medium | low
    reference: str = ""
    notes: str = ""
    #: The precondition / match-strength answers (row 3.18) beside the
    #: hit-count confidence. Empty when the model was not asked. (#3843)
    jev: dict = field(default_factory=dict)


@dataclass
class KnownExploitReport(_Artefact):
    matches: list[KnownExploitMatch] = field(default_factory=list)
    patternsChecked: int = 0
    highConfidenceCount: int = 0
    notes: str = ""


# ── Phase 4.8 — Async-Composition Review Lane ────────────────────────────


@dataclass
class AsyncReviewItem:
    """One async/cross-message boundary to inspect during manual review."""

    id: str = ""
    site: str = ""                # the async pattern / boundary
    files: list[str] = field(default_factory=list)
    # request | pending | claim | settle | callback | unknown — `_phase_fallback`
    # may also substitute a named upstream lifecycle state for `unknown`. (#2479)
    lifecyclePhase: str = ""
    # reentrancy | ordering | stale-read | double-claim (and, only from a
    # typed-model answer, replay) (#3904)
    hazard: str = ""
    invariant: str = ""           # what must hold across the async gap
    reviewerPrompt: str = ""
    severity: str = "medium"
    #: The typed per-boundary answers behind ``hazard`` / ``lifecyclePhase`` /
    #: ``severity``, each with its decision id and the template value as
    #: ``heuristicValue``. Absent when the model is off. (#3904)
    jev: dict = field(default_factory=dict)


@dataclass
class AsyncCompositionReview(_Artefact):
    items: list[AsyncReviewItem] = field(default_factory=list)
    boundaryCount: int = 0
    notes: str = ""


# ── Phase 4.6 — Lifecycle-State Review ───────────────────────────────────


@dataclass
class LifecycleReviewItem:
    id: str = ""
    state: str = ""
    entryFunctions: list[str] = field(default_factory=list)
    exitFunctions: list[str] = field(default_factory=list)
    # Where the state lives. Without it a reviewer given a lifecycle item has
    # the state's name and nothing to open — the sibling `AsyncReviewItem`
    # carries the same field for the same reason. (#2426)
    files: list[str] = field(default_factory=list)
    # no-exit | unreachable-state | transition-guard | terminal-state
    # | no-transitions        (kept in step with `lifecycle_review._classify`)
    hazard: str = ""
    invariant: str = ""
    reviewerPrompt: str = ""
    severity: str = "medium"
    #: Typed answers for the terminal flag, hazard, severity and invariant
    #: pick, each beside the stem / overlap value it sits beside. Absent when
    #: the model is off. (#3901)
    jev: dict = field(default_factory=dict)


@dataclass
class LifecycleReview(_Artefact):
    items: list[LifecycleReviewItem] = field(default_factory=list)
    stateCount: int = 0
    notes: str = ""


# ── Phase 4.15 — Business-Logic / Spec-Conformance Review ────────────────


@dataclass
class SpecConformanceItem:
    id: str = ""
    spec: str = ""                # the invariant / documented claim
    category: str = ""
    status: str = ""              # enforced | unenforced | drift | unknown
    enforcedAt: list[str] = field(default_factory=list)
    reviewerPrompt: str = ""
    severity: str = "medium"
    #: Typed answers: per flow layer, whether the body enforces each spec item
    #: (#3896); per documented invariant, its status and severity (#3899).
    #: Each beside the token-presence or constant value. Absent when the model
    #: is off.
    jev: dict = field(default_factory=dict)


@dataclass
class BusinessLogicReview(_Artefact):
    items: list[SpecConformanceItem] = field(default_factory=list)
    invariantCount: int = 0
    driftCount: int = 0
    flowCount: int = 0
    notes: str = ""


# ── Phase 5A — Automated Test Prep ───────────────────────────────────────


@dataclass
class ExistingSuiteResults:
    framework: str = ""
    totalTests: int = 0
    passed: int = 0
    failed: int = 0
    skipped: int = 0
    coverage: dict = field(default_factory=dict)
    failedTests: list[str] = field(default_factory=list)
    gasReport: dict = field(default_factory=dict)
    # Run health, distinct from the pass/fail outcome. "ok" = the suite executed
    # and produced parseable results (even if some tests failed — those live in
    # ``failed``); "compile-failed" = the build/test tool errored and yielded no
    # results, so 0 failed must NOT be read as a clean baseline (#1123);
    # "not-run" = the suite was never executed (--skip-tools, no runner binary,
    # unsupported/undetected framework) — 0/0/0 with status "ok" was
    # indistinguishable from a genuinely passing empty suite (#2244);
    # "timeout" = the suite compiled and started but exceeded its budget, which
    # was previously mislabelled "compile-failed" (#2327).
    # "degraded" = the suite ran but its tally is not a verdict — e.g. its fork
    # setup never reached a chain, so tests aborted in `before all` and were
    # counted as failures when their state is actually UNKNOWN (#3333).
    status: str = "ok"
    #: Why the suite did not produce a verdict, when ``status`` is not "ok".
    #: Empty for a real run. (#2244)
    skippedReason: str = ""
    #: Credentials this run handed to the target's own test code (names only,
    #: never values). Declaring a fork endpoint is a real exposure — the target's
    #: suite can read it — so it is recorded rather than left to be inferred from
    #: the code. (#3333)
    credentialsExposed: list[str] = field(default_factory=list)


@dataclass
class DiscoveredInvariant:
    source: str = ""
    property: str = ""
    confidence: str = ""
    category: str = ""


@dataclass
class DifferentialScaffold:
    target: str = ""
    previewFn: str = ""
    executionFn: str = ""
    scaffoldPath: str = ""


@dataclass
class SuitePrep(_Artefact):
    existingSuiteResults: ExistingSuiteResults = field(
        default_factory=ExistingSuiteResults
    )
    discoveredInvariants: list[DiscoveredInvariant] = field(default_factory=list)
    differentialScaffolds: list[DifferentialScaffold] = field(default_factory=list)


# ── Phase 5B — Semi-Automated Testing ────────────────────────────────────


@dataclass
class HandlerScaffold:
    contract: str = ""
    functions: list[str] = field(default_factory=list)
    invariants: list[str] = field(default_factory=list)
    scaffoldPath: str = ""
    #: generated = a handler that drives the target; skipped = a target with no
    #: drivable surface, carrying ``skippedReason``; degraded = a manifest whose
    #: properties could not be encoded (written by ``fold_into_test_workspace``).
    status: str = "generated"
    #: The handler functions actually wired — the action space the fuzzer gets
    #: to search. ``functions`` lists the *target's* entry points; a scaffold
    #: could carry those and still drive nothing, which is exactly what every
    #: scaffold did before: the handler body was a ``// TODO`` comment, so the
    #: campaign searched an empty action space and reported no violations.
    #: (#3717)
    actions: list[str] = field(default_factory=list)
    #: Why no handler was written. Empty for a generated one.
    skippedReason: str = ""
    #: ``{"signature", "reason"}`` per entry point the handler cannot reach. A
    #: named absence is a coverage limitation; an unnamed one reads as tested.
    unreachableEntrypoints: list[dict] = field(default_factory=list)
    #: Wired moves that are NOT functions of the target: an unsolicited ERC-20
    #: transfer in, a bare ETH send. The fuzzer cannot search a move it was
    #: never given, and a donation is the move that breaks a vault pricing
    #: shares off its own balance. (#3717)
    adversarialMoves: list[str] = field(default_factory=list)
    #: ``{"move", "reason"}`` for an adversarial move deliberately not wired.
    absentAdversarialMoves: list[dict] = field(default_factory=list)


@dataclass
class FuzzCampaign:
    tool: str = ""
    config: dict = field(default_factory=dict)
    targets: list[str] = field(default_factory=list)
    #: configured = a real campaign for an installed tool; not-configured = the
    #: placeholder recorded when no fuzzer could be configured. The placeholder
    #: used to claim ``configured``, so ``--skip-tools`` on a machine with every
    #: fuzzer installed wrote a "configured" Foundry campaign. (#2284)
    status: str = "configured"
    resultsPath: str = ""
    #: Why no real campaign was configured. Empty for a real one. (#2284)
    skippedReason: str = ""
    #: The invocation to run this campaign with. echidna and medusa both shell
    #: out to crytic-compile, whose foundry backend skips the test directory the
    #: generated harness lives in (so the engine cannot find the contract) and
    #: runs `forge clean` first (so it wipes the sibling Foundry campaign's
    #: cache). The bypass flags are not guessable, and a config file alone
    #: cannot carry them, so the campaign states its own command. (#3433)
    command: list[str] = field(default_factory=list)
    #: A dependency the tool needs and does not ship. Non-empty means the
    #: campaign is configured but will not compile until it is installed.
    missingDependency: str = ""


@dataclass
class AdversarialMock:
    type: str = ""
    mockPath: str = ""
    wiredTo: list[str] = field(default_factory=list)
    status: str = "generated"


@dataclass
class TriagedInvariant:
    property: str = ""
    source: str = ""
    verdict: str = "test-worthy"
    assignedTo: str = ""
    #: Typed-model answers beside the heuristic verdict and lane: the
    #: test-worthiness probability and a paraphrase ``duplicateOf`` proposal
    #: (#3725), the lane Choice with its ``heuristicValue`` (#3728). Empty, and
    #: absent from the artifact, when the model did not run.
    jev: dict = field(default_factory=dict)


@dataclass
class SuiteWorkspace(_Artefact):
    handlerScaffolds: list[HandlerScaffold] = field(default_factory=list)
    fuzzCampaigns: list[FuzzCampaign] = field(default_factory=list)
    adversarialMocks: list[AdversarialMock] = field(default_factory=list)
    triagedInvariants: list[TriagedInvariant] = field(default_factory=list)
    invariantHarnesses: list[str] = field(default_factory=list)
    aggregatedResults: dict = field(default_factory=dict)
    #: Whether the generated suite can decide anything. ``invariantHarnesses``
    #: counts *files*, and the 5B.1b template has no assertion branch at all —
    #: every invariant it emits is ``revert("... not implemented")`` — so a
    #: healthy-looking count described a suite that asserts nothing. The p5 skill
    #: tells the agent to read ``familyGapSuspected`` from this artefact, and it
    #: was never written here. (#3279)
    harnessCoverage: dict = field(default_factory=dict)
    #: What the generated handlers can DRIVE, which is the other half of what a
    #: campaign needs and was never reported: how many of the target's entry
    #: points became actions, which could not, and which adversarial moves are
    #: absent. A campaign over an empty action space reports zero violations and
    #: reads as a clean run. (#3717)
    actionCoverage: dict = field(default_factory=dict)
    #: ``familyGapSuspected`` was correct, was reported, and changed nothing,
    #: because nothing downstream acted on it. These two fields are what the
    #: closure ledger reads (:func:`phase_closure.note_artifact_decision`), so a
    #: scaffold-only suite now closes the phase as ``decided: false`` with the
    #: reason, lands in ``phase_status.undecided`` and reaches the Phase-8
    #: coverage limitations. The phase still closes: accounting for a tool and
    #: deciding something are different claims and only the second is false
    #: here. (#3705)
    decided: bool = True
    undecidedReason: str = ""


# ── Phase 5 — Dynamic Analysis Results (test-results.json) ──────────────


@dataclass
class SuiteRun:
    method: str = ""
    tool: str = ""
    target: str = ""
    property: str = ""
    result: str = ""
    counterexample: str = ""
    duration: str = ""
    coverage: str = ""
    notes: str = ""
    # Originating p4 finding id, when the run was seeded from a finding-targeted
    # harness/campaign. Lets a failing run join back to its finding by id and
    # carries through to the derived Violation (#1270); read by p7 reproduction
    # detection (testRuns[].findingId). Empty for untagged/tool-native output.
    findingId: str = ""
    #: The typed-model counterexample class of a ``fail`` run (#3754): one of
    #: ``jev_p5.TRIAGE_CLASSES`` or ``unknown``. ``result`` stays what forge
    #: measured; this sits beside it. Empty, and absent from the artifact, when
    #: the model did not run.
    triageClass: str = ""
    jev: dict = field(default_factory=dict)


@dataclass
class Violation:
    property: str = ""
    method: str = ""
    tool: str = ""
    counterexample: str = ""
    severity: str = ""
    findingId: str = ""
    #: Counterexample triage (#3750): breach, harness artefact, unreachable
    #: precondition, wrong assertion, or fee/donation sink, or ``unknown`` below
    #: the confidence bar. One more signal beside ``severity``, never a change
    #: to it. Empty, and absent from the artifact, when the model did not run.
    triageClass: str = ""
    #: The finding this violation most likely restates (#3773): a PROPOSAL for
    #: the agent to apply. It never sets ``dynamicallyConfirmed`` and never
    #: stops the ``DYN-NNN`` entry being created.
    proposedFindingId: str = ""
    jev: dict = field(default_factory=dict)


#: Row keys a keyless run never writes. Declared on the row dataclasses so the
#: model has one shape, and dropped from the artifact while empty so a run
#: without TYPESAFE_API_KEY writes the bytes it wrote before they existed.
#: (#3750, #3773)
_MODEL_ONLY_ROW_KEYS = ("triageClass", "proposedFindingId")


def drop_empty_model_keys(row: dict) -> dict:
    """*row* without an empty model-only key (and without an empty ``jev``)."""
    return {
        k: v for k, v in row.items()
        if not ((k in _MODEL_ONLY_ROW_KEYS or k == "jev") and not v)
    }


@dataclass
class ProvenProperty:
    property: str = ""
    tool: str = ""
    scope: str = ""


@dataclass
class DynamicAnalysisResults(_Artefact):
    testRuns: list[SuiteRun] = field(default_factory=list)
    violations: list[Violation] = field(default_factory=list)
    provenProperties: list[ProvenProperty] = field(default_factory=list)
    notes: str = ""
    # Compact evidence summaries folded in from the p5 lanes that write their own
    # artefact but otherwise never reach p7/p8: mutation adequacy, gas/DoS
    # hotspots, and fork-scenario outcomes. Each is None when the lane did not run
    # or produced no evidence, so p7/p8 degrade cleanly to the intrinsic signals
    # instead of crashing on absent data. (#1277)
    mutationSummary: dict | None = None
    gasDosSummary: dict | None = None
    forkSummary: dict | None = None
    # True when no test runner actually executed (forge/medusa/echidna/etc. absent
    # or `--skip-tools`) and nothing was collected. Distinguishes an empty
    # violations/provenProperties set caused by a skipped runner from a genuinely
    # clean run, so p6/p8 do not read absence as a positive result. (#1279)
    degraded: bool = False
    #: ``[{tool, reason}]`` — why each lane decided nothing, when one did not.
    #:
    #: This used to be an ad-hoc flat `skippedReason` STRING that
    #: `record_undecided` wrote onto the shared `test-results.json`. Eleven
    #: producers fold into that document and every one of them returns the
    #: MERGED dict, so a certora skip was copied forward and returned verbatim
    #: as `incentive_sim`'s, `fork_test`'s and `gas_dos_test`'s own — none of
    #: which invokes Certora. And because no schema owned the key, the next
    #: `test_results` run rebuilt the document and erased it, along with
    #: `degraded`. So the field did two opposite wrong things in one run: it
    #: leaked to three tools that never earned it, then vanished from the
    #: artefact where it was true. A list keyed by tool cannot be mistaken for
    #: the caller's own. (#3597, #3562)
    undecidedLanes: list[dict] = field(default_factory=list)
    #: The handler revert-rate gate: ``{status, floor, handlers[], lowCoverage,
    #: vacuousCampaigns, reason}``. A handler with under 5% non-reverting calls
    #: carries ``flag: LOW_COVERAGE_HANDLER``; ``status: fail`` means a whole
    #: campaign was, so its passes were made ``inconclusive``. (AUDIT-211)
    handlerCoverage: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = _Artefact.to_dict(self)
        for key in ("testRuns", "violations"):
            rows = d.get(key)
            if isinstance(rows, list):
                d[key] = [drop_empty_model_keys(r) if isinstance(r, dict) else r
                          for r in rows]
        return d


# ── Phase 5 — Invariant/harness derivation (invariant-derivation.json) ──────
#
# The declarative output of the taxonomy → invariant/harness derivation engine
# (#1986): the bug-taxonomy mapping (bug family → contract-feature preconditions →
# applicable invariants → harness skeleton) is encoded as Datalog rules
# (logic/rules/invariant_derivation.dl) over facts extracted from the source and
# the p1 artefacts. Each derived candidate carries the preconditions that fired
# (why-provenance, #1989), a taxonomy family, and a severity weight; the ranked
# list feeds consolidate_invariants, and from there invariant_suite, so the
# machine-checkable ones become runnable assertions instead of a review-me stub.


@dataclass
class DerivedInvariant:
    id: str = ""                                   # template id (taxonomy-aligned)
    contract: str = ""
    family: str = ""                               # taxonomy family slug
    severity: int = 0                              # 1..9 weight from the rule
    expression: str = ""                           # Solidity bool expr, "" if descriptive
    machineCheckable: bool = False                 # True when a real assertion is bound
    description: str = ""
    # The ground facts that derived this candidate (why-provenance): each rendered
    # as e.g. ``is_erc4626("Vault")`` — so "why did this invariant fire here?" is
    # inspectable, not a templated assertion string.
    preconditions: list[str] = field(default_factory=list)
    #: The typed-model ``fuzzPriority`` Score that ordered this candidate, with
    #: the template ``severity`` as its heuristicValue (#3734). Absent when the
    #: model did not run.
    jev: dict = field(default_factory=dict)


@dataclass
class DerivedHarness:
    contract: str = ""
    skeleton: str = ""                             # invariant-fuzz | echidna | two-instance-relay
    engine: str = ""                               # foundry | echidna | medusa
    rationale: str = ""


@dataclass
class InvariantDerivation(_Artefact):
    status: str = "run"                            # run | no-target
    rulesetVersion: str = ""
    # Which inputs contributed facts (source always; fingerprint/value-flow when
    # the p1 artefacts are present) — "empty ≠ clean" provenance.
    factSources: list[str] = field(default_factory=list)
    factsExtracted: int = 0
    contractsAnalyzed: list[str] = field(default_factory=list)
    candidateInvariants: list[DerivedInvariant] = field(default_factory=list)
    candidateHarnesses: list[DerivedHarness] = field(default_factory=list)
    machineCheckableCount: int = 0
    descriptiveCount: int = 0
    #: Which sample supplier produced the observed states the miner ran on, and
    #: why the ones that produced nothing produced nothing. Before #3353/#3354 no
    #: supplier reached the miner in a real pipeline run at all — neither
    #: entrypoint passed ``state_samples`` — so "mined nothing" and "was never
    #: given a state to mine" were the same empty result.
    sampleProvenance: dict = field(default_factory=dict)
    #: Mined predicates whose variables touch the surface a fork MODIFIED
    #: (``fork-delta.json``). A relation that held across the whole upstream
    #: history, over code the fork then changed, is the first thing to fuzz —
    #: "the bug lives in the diff" with a property attached. Ranking only: every
    #: one of these is still a ``verified: False`` candidate. (#3353)
    priorityFuzzTargets: list[str] = field(default_factory=list)
    notes: str = ""


# ── invariant-discharge.json (z3 CHC/SMT discharge, #2014) ───────────────


@dataclass
class InvariantVerdict:
    """One derived invariant's static-discharge verdict."""

    id: str = ""
    contract: str = ""
    family: str = ""
    expression: str = ""
    # tautology | contradiction | contingent | unparsed
    # | assumption-entailed | assumption-refuted  (the last two: decided only
    # once an interface contract's callee guarantee replaced the opaque-call
    # fresh real, #3365)
    verdict: str = ""
    # True for tautology / contradiction — a degenerate candidate (trivially true
    # or vacuous) that would give a false-green if only fuzzed. NOT set for a
    # tautology that only holds over unbounded reals (a subtraction the
    # abstraction cannot underflow): over uint256 that is a real property. (#2314)
    degenerate: bool = False
    # Non-empty when the invariant's SHAPE is eligible for the z3 Fixedpoint
    # (CHC) monotone preservation lemma. The lemma is input-independent, so this
    # is not a proof about this invariant or this protocol's transition
    # relation. (#2313)
    preservation: str = ""
    # Why a verdict should be read with a caveat (e.g. a reals-only tautology
    # that is a genuine uint256 underflow property). (#2314)
    note: str = ""
    # The call terms whose interface-contract guarantee the verdict rested on.
    # Non-empty only for assumption-entailed / assumption-refuted, so "proven"
    # and "proven under assumption X" can never be read as the same claim.
    # (#3365)
    assumptions: list[str] = field(default_factory=list)


@dataclass
class InvariantDischarge(_Artefact):
    """Static discharge of #1986-derived invariants with z3 (#2014).

    Abstracts each opaque call term as a fresh non-negative real and proves /
    refutes the decidable fragment (tautology / contradiction), handing the
    contingent ones — whose truth depends on the transition semantics — to the
    p5 fuzz/formal lane. No-ops (status ``skipped``) when z3 is absent.

    Where ``interface-contracts.json`` supplies a callee guarantee for a call
    term, that guarantee replaces the fresh real and a candidate the bare
    abstraction could not decide becomes decidable (#3365). Those verdicts are
    counted separately, because they hold under a trust assumption the audit has
    not discharged rather than unconditionally.
    """

    status: str = "run"                            # run | skipped
    solver: str = "z3"
    skippedReason: str = ""
    verdicts: list[InvariantVerdict] = field(default_factory=list)
    candidatesConsidered: int = 0
    machineCheckable: int = 0
    tautologies: int = 0
    contradictions: int = 0
    contingent: int = 0
    unparsed: int = 0
    assumptionEntailed: int = 0
    assumptionRefuted: int = 0
    #: How many callee guarantees were available. Zero means the run used the
    #: pre-#3365 opaque-call abstraction throughout, which is the honest reading
    #: of a result with no assumption-entailed verdicts.
    interfaceContracts: int = 0
    notes: str = ""


# ── interface-contracts.json (assume-guarantee, #3364) ───────────────────
#
# The rows are the frozen value objects `logic/assume_guarantee.py` returns,
# carried as plain dicts rather than re-declared here. Re-declaring them would
# put the same schema in two places, and the pure core's definitions are the
# ones a checker actually constructs, so they are the ones that must not drift.


@dataclass
class InterfaceContracts(_Artefact):
    """The assumption inventory as ``(component, assume, guarantee)`` triples.

    audit-core collected assumptions from four producers and never paired one
    with a guarantee, checked it, or discharged it. This is that pairing plus
    the discharge step (#3364).

    * ``contracts`` — one triple per caller-side assumption, each tracing back
      to the producer that recorded it via ``source``. Nothing is re-detected.
    * ``discharges`` — ``discharged`` where a checker established the callee's
      guarantee, ``violated`` where the callee demonstrably does not provide it,
      ``residual`` everywhere else. There is no path from "could not decide" to
      "discharged".
    * ``residualTrustAssumptions`` — every ``residual``, as the caveat the
      report has to carry: the result holds *if* the integrated protocol
      behaves. An external callee's guarantee is undischargeable by definition,
      so this is the normal destination for one, not a failure.
    * ``findings`` — the ``violated`` set. An internal callee that does not
      establish a caller's assumption is a bug in this codebase.
    * ``calleeGuarantees`` — the machine-readable half, consumed as the
      cross-call transition model by ``invariant_discharge`` and Houdini in
      place of the opaque-call abstraction (#3365).
    """

    status: str = "run"                    # run | skipped
    skippedReason: str = ""
    contracts: list[dict] = field(default_factory=list)
    discharges: list[dict] = field(default_factory=list)
    residualTrustAssumptions: list[dict] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    calleeGuarantees: list[dict] = field(default_factory=list)
    internalCallees: int = 0
    externalCallees: int = 0
    unresolvedCallees: int = 0
    discharged: int = 0
    violated: int = 0
    residual: int = 0
    notes: str = ""


# ── bridge-interface-contracts.json (cross-chain A-G, #3366) ─────────────


@dataclass
class BridgeInterfaceContracts(_Artefact):
    """The cross-chain bridge interface as an assume-guarantee pair (#3366).

    The replay and ordering harnesses check two instances against each other
    and never state the interface itself as a contract. The high-value
    cross-chain bug lives exactly there: the destination assumes more than the
    source guarantees.

    ``pairs`` is one row per packet field. A field the destination re-checks is
    covered, because re-checking is the opposite of assuming. A field the
    emitter validates is covered, because validating is what guaranteeing
    means. A field that is neither is the mismatch. ``witnessScenarios`` are the
    mismatches handed to the two-instance harness as the replay/ordering
    scenario that would exhibit them.
    """

    status: str = "run"                    # run | skipped | not-applicable
    skippedReason: str = ""
    channel: dict = field(default_factory=dict)
    pairs: list[dict] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    residualTrustAssumptions: list[dict] = field(default_factory=list)
    witnessScenarios: list[str] = field(default_factory=list)
    #: False when no ``send``/``encode`` pattern was found, i.e. the emitting
    #: handler lives on a counterparty chain this audit never saw. Every gap is
    #: then a residual trust assumption rather than a finding.
    sourceSideAudited: bool = False
    covered: int = 0
    gaps: int = 0
    notes: str = ""


# ── Phase 5.10 — Mutation Testing ────────────────────────────────────────


@dataclass
class Mutant:
    """One generated mutant and its verdict against the test suite."""

    id: str = ""
    file: str = ""
    line: int = 0
    operator: str = ""       # AOR | ROR | BOR | LOR | guard-removal | literal-flip | LVR
    original: str = ""
    mutated: str = ""
    snippet: str = ""
    # candidate (planned, not yet run) | killed | survived | timeout | uncovered
    status: str = "candidate"


@dataclass
class MutationSurvivor:
    """A mutant the suite failed to catch — a concrete test-adequacy gap."""

    id: str = ""
    file: str = ""
    line: int = 0
    operator: str = ""
    snippet: str = ""
    reason: str = ""
    #: The typed model's ``equivalent`` Noul: is the mutant semantically the
    #: original (#3794)? The row stays a survivor either way. Absent when the
    #: model did not run.
    jev: dict = field(default_factory=dict)


@dataclass
class FileMutationSummary:
    file: str = ""
    mutants: int = 0
    survived: int = 0


@dataclass
class TruncatedFile:
    """A file whose mutant generation hit the per-file cap (no silent drops)."""

    file: str = ""
    generated: int = 0
    dropped: int = 0


@dataclass
class MutationResults(_Artefact):
    engine: str = ""
    engineAvailable: bool = False
    toolInvoked: bool = False
    status: str = "planned"          # planned | run
    filesAnalyzed: int = 0
    operators: list[str] = field(default_factory=list)
    totalMutants: int = 0
    #: Mutants the plan GENERATED before the per-file cap. `totalMutants` is the
    #: post-truncation number, so on a target where 179 candidates were cut to
    #: 40 every consumer read a 40-mutant plan with no indication that 78% of it
    #: was discarded by a default. The pre-truncation figure survived only
    #: inside `truncatedFiles`, which nothing surfaces. (#3660)
    candidateMutants: int = 0
    killed: int = 0
    survived: int = 0
    timeout: int = 0
    uncovered: int = 0
    mutationScore: float | None = None
    #: How many tests the *unmutated* baseline `forge test` actually executed.
    #: ``0`` is refused before any mutant is scored — every run would "pass",
    #: every mutant would read as surviving, and the campaign would report a 0%
    #: kill rate that measured nothing. ``None`` means the count could not be
    #: read from forge's output, which is a caveat on the score, not a zero.
    #: (#3530)
    baselineTestsExecuted: int | None = None
    mutants: list[Mutant] = field(default_factory=list)
    survivors: list[MutationSurvivor] = field(default_factory=list)
    byFile: list[FileMutationSummary] = field(default_factory=list)
    truncatedFiles: list[TruncatedFile] = field(default_factory=list)
    #: Candidate sources the scope filter dropped, with the reason. Recorded so
    #: an over-broad exclusion is visible rather than silently shrinking
    #: ``filesAnalyzed``. (#2318)
    excludedFiles: list[str] = field(default_factory=list)
    notes: str = ""


# ── Phase 5.10b — invariant-kill-rate.json (#3372) ───────────────────────
# `mutation_testing` measures the TARGET's test-suite adequacy. This measures
# audit-core's own *generated invariants*: seed a fault, ask whether a derived
# invariant catches it. Unlike corpus recall (#3305) it needs no labelled ground
# truth, so it scores the derivation layer on any target at all.


# mutable builder: one row per planned mutant, created up front so the plan is
# emitted even when nothing runs, then stamped with its verdict as the campaign
# reaches it. Building the plan twice (once to report, once to score) is how the
# offline output and the measured output drift apart.
@dataclass
class MutantKill:
    """One mutant, and which generated invariants killed it."""

    mutantId: str = ""
    file: str = ""
    line: int = 0
    operator: str = ""
    snippet: str = ""
    #: killed | survived | not-run | unapplied. ``survived`` is a coverage gap
    #: in the DERIVATION, not in the target's tests.
    status: str = "not-run"
    killedBy: list[str] = field(default_factory=list)   # invariant ids


@dataclass
class InvariantKillScore:
    invariantId: str = ""
    function: str = ""
    #: The derivation method(s) that produced this invariant, so the score can
    #: be attributed to a method rather than only to the whole layer.
    methods: list[str] = field(default_factory=list)
    mutantsKilled: int = 0
    killRate: float | None = None


@dataclass
class MethodKillScore:
    """The gate number: a derivation method's measured mutant kill-rate."""

    method: str = ""
    invariants: int = 0
    mutantsKilled: int = 0
    killRate: float | None = None


@dataclass
class DischargeCrossCheck:
    """Discharge verdict vs. measured kills, for one invariant.

    An independent confirmation in both directions: a candidate discharge calls
    a **tautology** checks nothing, so it must kill zero mutants, and a
    **contingent** one that kills nothing is suspicious. A divergence is a bug in
    one of the two passes, and which one is not decidable from here. (#3369)
    """

    invariantId: str = ""
    verdict: str = ""
    mutantsKilled: int = 0
    divergence: bool = False
    note: str = ""
    #: The typed model's proposed ``cause`` of a divergence (#3794): a proposal
    #: for the human the flag is for, never a resolution of it. Absent when the
    #: model did not run.
    jev: dict = field(default_factory=dict)


@dataclass
class InvariantKillRate(_Artefact):
    #: run | planned | no-mutants | no-invariants. ``planned`` means the plan
    #: below stands and the score is UNMEASURED, never zero.
    status: str = "planned"
    skippedReason: str = ""
    degraded: bool = True
    driver: str = ""                 # what executed the mutants
    invariantsPlanned: int = 0
    invariantsScored: int = 0
    mutantsPlanned: int = 0
    mutantsScored: int = 0
    mutantsKilled: int = 0
    #: How many harness tests the *unmutated* baseline run executed. A campaign
    #: whose baseline executed nothing scores every mutant as surviving, which
    #: reads as a 0% kill rate rather than as the empty run it is, so the count
    #: travels with the score. (#3530)
    baselineTestsExecuted: int = 0
    #: killed / scored. ``None`` when nothing was executed — the difference
    #: between "our invariants kill 0%" and "we never measured".
    invariantKillRate: float | None = None
    perMutant: list[MutantKill] = field(default_factory=list)
    perInvariant: list[InvariantKillScore] = field(default_factory=list)
    perMethod: list[MethodKillScore] = field(default_factory=list)
    #: Mutants no invariant killed. Each is a lead: add a family, or a manual
    #: invariant. Not a test-suite gap.
    unkilled: list[MutantKill] = field(default_factory=list)
    dischargeCrossCheck: list[DischargeCrossCheck] = field(default_factory=list)
    #: Properties that do not HOLD on the unmutated tree, so they cannot
    #: distinguish a mutant from the original and are excluded from scoring.
    excludedInvariants: list[dict] = field(default_factory=list)
    #: The #3304-parallel gate: which derivation methods carry a measured
    #: kill-rate and which do not.
    gate: dict = field(default_factory=dict)
    notes: str = ""


# ── Phase 5.11 — Dynamic Gas & DoS Testing ───────────────────────────────


@dataclass
class GasHotspot:
    """A gas-scaling / DoS-prone site found by the static scan."""

    id: str = ""
    file: str = ""
    line: int = 0
    # unbounded-loop | external-call-in-loop | storage-write-in-loop |
    # unbounded-growth
    kind: str = ""
    growthClass: str = ""    # O(n)-user | O(n)-bounded | O(1)
    function: str = ""
    snippet: str = ""
    severity: str = "medium"
    rationale: str = ""
    #: Typed-model ``growable`` / ``recoverable`` Nouls and the ``severity``
    #: Score that ordered this hotspot, with the fixed regex grade as its
    #: heuristicValue (#3789). ``severity`` above is never changed by them.
    #: Absent when the model did not run.
    jev: dict = field(default_factory=dict)


@dataclass
class GasCurvePoint:
    inputSize: int = 0
    gasUsed: int = 0


@dataclass
class GasScalingResult:
    """Measured gas curve for a hotspot (folded in when a harness ran)."""

    hotspotId: str = ""
    function: str = ""
    curve: list[GasCurvePoint] = field(default_factory=list)
    #: Input size at which gas first exceeds the gate. Meaningful only when
    #: ``crossesLimit`` is true — 0 is a real input size (a function already over
    #: the gate at size 0 is the *worst* DoS result), and reading 0 as "never"
    #: made that case indistinguishable from a clean curve, then dropped it via a
    #: truthiness filter. (#2308)
    crossesLimitAt: int = 0
    #: Whether the curve crosses the gate at all. (#2308)
    crossesLimit: bool = False
    blockGasLimit: int = 0


@dataclass
class GasRegressionEntry:
    """One function's current gas diffed against a committed baseline."""

    function: str = ""
    baselineGas: int = 0
    currentGas: int = 0
    deltaGas: int = 0        # currentGas - baselineGas (negative = improvement)
    deltaPct: float = 0.0    # delta as a percentage of the baseline
    regressed: bool = False  # delta exceeds the tolerance


@dataclass
class GasRegressionReport:
    """Gas-snapshot regression diff against a committed baseline (doc 5.11 §11.2).

    ``status``: ``none`` (no current snapshot to compare), ``recorded`` (current
    gas captured but no baseline yet — first run), ``compared`` (diffed against a
    baseline).
    """

    status: str = "none"            # none | recorded | compared
    tolerancePct: float = 0.0       # allowed % increase before flagging a regression
    baselineFunctions: int = 0
    entries: list[GasRegressionEntry] = field(default_factory=list)
    regressions: int = 0            # entries with regressed=True
    notes: str = ""


@dataclass
class GasDosResults(_Artefact):
    status: str = "planned"          # planned | run
    toolInvoked: bool = False
    filesAnalyzed: int = 0
    blockGasLimit: int = 0
    hotspots: list[GasHotspot] = field(default_factory=list)
    scalingResults: list[GasScalingResult] = field(default_factory=list)
    gasRegression: GasRegressionReport = field(default_factory=GasRegressionReport)
    harnessScaffoldPath: str = ""
    #: Candidate sources the scope filter dropped, with the reason. (#2318)
    excludedFiles: list[str] = field(default_factory=list)
    notes: str = ""


# ── Phase 5D — Incentive / Agent-Strategy Simulation ─────────────────────


@dataclass
class ActionStep:
    actor: str = ""
    action: str = ""
    note: str = ""


@dataclass
class IncentiveStrategy:
    id: str = ""                     # template id, e.g. "first-mover-exit"
    bugClass: str = ""               # class-22 row evidenced, e.g. "22.4"
    title: str = ""
    actor: str = ""
    trace: list[ActionStep] = field(default_factory=list)
    honestPayoff: float = 0.0
    adversarialPayoff: float = 0.0
    profitDelta: float = 0.0
    honestIsDominant: bool = True
    actors: int = 1                  # actors modelled (N for the multi-agent games)
    parameters: dict[str, float] = field(default_factory=dict)  # payoff signals used
    assumption: str = ""             # break-even under which honest becomes dominant
    rationale: str = ""
    confidence: str = "candidate"    # surfaced for 4.5 confirmation, not proven
    # Which signal enumerated this template, strongest first: "threat-model" (a
    # p2 class-22 row — the design exhibits the surface), "category" /
    # "value-flow" (p1 recon — the protocol's TYPE suggests it). p2 enumerates,
    # p5 exercises; without this the two claims are indistinguishable in the
    # artefact and a category-level guess reads as a design finding. (#3547)
    activatedBy: list[str] = field(default_factory=list)
    # Deeper-fidelity model (#1649): a concrete parameterized scenario for the
    # dynamic class-22 rows (22.4 / 22.5 / 22.10 / 22.11), raising the candidate
    # from an abstract best-response payoff to an explicit run — withdrawal-queue
    # solvency, reflexivity price-path, reward-extraction ratio, tokenomics
    # runway. Empty for rows without a fidelity model. Additive metadata; it does
    # not change whether the strategy surfaces (still driven by profitDelta > 0).
    fidelityModel: dict = field(default_factory=dict)
    # Posture C — path to the emitted Foundry harness encoding this strategy's
    # economic race (scaffold; runnable-shaped, target-specific wiring TODO-marked).
    harnessPath: str = ""
    # Posture B — fork-evidence upgrade of the abstract candidate:
    # "reproduced" | "not-reproduced" | "unknown". "unknown" (with degraded=True)
    # whenever the toolchain is absent or the run errors/times out — never
    # "reproduced"/"clean" without evidence. The abstract candidate still stands.
    forkValidation: str = ""
    degraded: bool = False           # True when B could not obtain fork evidence


@dataclass
class IncentiveSimResults(_Artefact):
    status: str = "planned"          # planned | run
    protocolType: str = ""
    templatesEvaluated: int = 0
    strategies: list[IncentiveStrategy] = field(default_factory=list)
    # Enumeration route → how many evaluated templates it let in. All zero on
    # "threat-model" means p2 named no economic surface and the whole run rests
    # on p1 recon, which is a p2 gap rather than a p5 result. (#3547)
    enumeratedBy: dict[str, int] = field(default_factory=dict)
    notes: str = ""


# ── Phase 5.2 — Fork Testing ─────────────────────────────────────────────


@dataclass
class BoundAddress:
    name: str = ""
    address: str = ""
    chain: str = ""
    role: str = ""       # oracle | router | token | proxy | impl | integration


@dataclass
class ForkScenario:
    id: str = ""
    # oracle-staleness | liquidation-at-real-price | integration-drift | proxy-upgrade
    kind: str = ""
    target: str = ""
    description: str = ""


@dataclass
class ForkTesting(_Artefact):
    status: str = "planned"          # planned | run
    rpcRequired: bool = True
    toolInvoked: bool = False
    chains: list[str] = field(default_factory=list)
    boundAddresses: list[BoundAddress] = field(default_factory=list)
    scenarios: list[ForkScenario] = field(default_factory=list)
    harnessScaffoldPath: str = ""
    notes: str = ""


# ── Canonical finding identity (spans p4 → p10) ──────────────────────────
#
# A single finding is represented by differently-prefixed ids at each phase:
#   p4 review    F-001
#   p6/p7        CAND-001  (back-ref sourceId → F-001)
#   p8 report    H-01      (report-prep.findingIds maps CAND-001 → H-01)
# Before #1284 the ONLY CAND→H mapping lived in ``report-prep.findingIds`` and
# every cross-boundary consumer re-derived the join by hand (``findingId or id
# or candidateId``), several silently emitting empty joins. These give the
# pipeline ONE stable carrier + ONE derivation so joins stop re-deriving. (#1284)


@dataclass
class FindingIdentity(_Artefact):
    """Canonical, phase-spanning identity for one finding (#1284).

    Carries every id-space a finding travels through so a cross-phase consumer
    keys on one structure instead of rebuilding the CAND-→H- map from
    ``report-prep.findingIds``. All fields trailing-optional / default "".
    """

    sourcePhase: str = ""     # phase the finding originated in (e.g. p4_manual_review)
    p4Id: str = ""            # original p4 finding id (F-001), == sourceId
    candidateId: str = ""     # p6/p7 candidate id (CAND-001)
    assignedId: str = ""      # p8 report id (H-01)

    @property
    def canonicalId(self) -> str:
        """Most-specific assigned id, falling back to earlier id-spaces."""
        return self.assignedId or self.candidateId or self.p4Id


def _record_get(record: object, key: str) -> str:
    """Read ``key`` off a dict or dataclass-like record as a stripped str."""
    if isinstance(record, dict):
        val = record.get(key, "")
    else:
        val = getattr(record, key, "")
    return str(val or "").strip()


def canonical_finding_id(record: object) -> str:
    """Return the single stable join id for a finding-shaped record (#1284).

    Encodes — in one place — the id precedence that was previously copy-pasted
    as ``f.get("findingId") or f.get("id") or f.get("candidateId")`` across
    every phase boundary: the explicit upstream ``findingId`` wins, then the
    record's own ``id``, then ``candidateId``, then the ``sourceId`` back-ref.
    Accepts either a plain dict artifact or a dataclass instance.
    """
    return (
        _record_get(record, "findingId")
        or _record_get(record, "id")
        or _record_get(record, "candidateId")
        or _record_get(record, "sourceId")
    )


def effective_severity(record: object) -> str:
    """Return the authoritative severity for a finding-shaped record (#1960/#1962).

    The calibrated ``finalSeverity`` — set in p7C (``apply_severity_decisions`` or
    a hand edit) — is authoritative when present; otherwise the record's own
    ``severity`` (the p4/p7 prior). Consolidates the ``finalSeverity or severity``
    precedence that p8 report prep / report writing must apply so a completed p7
    calibration is always reflected downstream instead of being shadowed by the
    triage-time ``severity``. Accepts either a plain dict artifact or a dataclass
    instance.
    """
    return _record_get(record, "finalSeverity") or _record_get(record, "severity")


# ── Finding lineage / traceability (spans p3 → p10) ──────────────────────
#
# A finding is transformed, promoted, chained, re-scored and sometimes silently
# dropped as it moves p3→p10, but historically there was no record of that
# journey — and several transitions (candidate-only findings dropped at 7C
# #1186, violations that never re-enter the stream #1253) lost it entirely.
# ``LineageEvent`` records one transition; a finding accumulates a ``lineage``
# list of them, keyed to the canonical identity from #1284. This is the trail
# behind both the client-facing "finding journey" view and the audit-trail QA
# lens (see :mod:`audit_core.lineage`). (#1292)


@dataclass
class LineageEvent:
    """One recorded transition in a finding's lifecycle (#1292).

    ``event`` is one of the canonical transition kinds (``detected``,
    ``promoted``, ``validated``, ``severity-set``, ``chained``, ``dropped``,
    ``reported``, ``remediated``, ``monitored``). ``fromState`` / ``toState``
    capture the value that changed (a severity, a status, an id-space) and
    ``reason`` records *why* — the field the QA lens checks for on the
    transitions that must never happen silently (a drop, a severity change).
    All fields are trailing-optional so a partial trail is still valid.
    """

    phase: str = ""
    event: str = ""
    fromState: str = ""
    toState: str = ""
    reason: str = ""
    timestamp: str = ""

    def to_dict(self) -> dict:
        # Emit the issue's canonical JSON shape: ``from`` / ``to`` are Python
        # keywords so the dataclass carries ``fromState`` / ``toState`` but the
        # serialized trail uses the spec's short keys.
        return {
            "phase": self.phase,
            "event": self.event,
            "from": self.fromState,
            "to": self.toState,
            "reason": self.reason,
            "timestamp": self.timestamp,
        }


# ── Phase 6A — Automated Exploit Prep ────────────────────────────────────


@dataclass
class EconomicsTemplate:
    chainGasPrice: str = ""
    flashLoanAvailable: bool = False
    tvlContext: str = ""
    notes: str = ""
    #: The typed-model flash-loan answer (6.4, #3817) beside the substring
    #: guess it replaced, or the note that an operator's explicit value vetoed
    #: the model. Absent when the model did not run.
    jev: dict = field(default_factory=dict)


@dataclass
class ExploitCandidate:
    id: str = ""
    title: str = ""
    sourcePhase: str = ""
    sourceId: str = ""
    requiredActor: str = ""
    actorTrustLevel: str = ""
    privilegeFlag: str = "unknown"
    suggestedClassification: str = ""
    pocScaffoldPath: str = ""
    #: A hand-authored PoC bound to this candidate, which wins over the
    #: generated scaffold wherever a PoC path is read. (#3608)
    pocPath: str = ""
    #: Declared by the auditor, never inferred: this finding is about what a
    #: trusted role can do, so its PoC may act as one. (AUDIT-204)
    trustedAdmin: bool = False
    #: A ``validation_gate`` carve-out, for a finding with no exploit to run.
    nonExploit: dict = field(default_factory=dict)
    #: The reviewer's bug condition, and what the search for an input made of it:
    #: ``status`` (solved | not-found | undecided | skipped), ``reason``, ``call``,
    #: ``inputs``. Only a call that ``forge`` replayed is ``solved``.
    bugCondition: dict = field(default_factory=dict)
    solvedInput: dict = field(default_factory=dict)
    economicsTemplate: EconomicsTemplate = field(default_factory=EconomicsTemplate)
    # Phase 4 → Phase 6 promotion annotations (from exploit-candidates.json).
    # ``promoted`` marks a candidate the auditor explicitly promoted; the
    # reviewer's ``attackPath`` / ``readyForPoc`` judgment rides along so it
    # reaches PoC construction instead of being discarded (S4_3 → S6). (#1257)
    attackPath: str = ""
    readyForPoc: bool = False
    promoted: bool = False
    # Independent-lane convergence carried forward from p4 lane-convergence.
    # ``convergence`` is the number of *distinct* review lanes that reached this
    # bug; ``needsRefutation`` marks the inverse signal — one lane rated it
    # Critical/High while every other lane read the same code and walked past,
    # which is the shape of a false positive and is worth refuting before it
    # consumes PoC effort. (#3299)
    convergence: int = 0
    foundByLanes: list[str] = field(default_factory=list)
    needsRefutation: bool = False
    #: Typed-model answers for this candidate (6.1 class, 6.2 actor and
    #: privilege, 6.3 PoC-worthiness), each beside the keyword value it sits
    #: over as ``heuristicValue``. Absent when the model did not run. (#3718)
    jev: dict = field(default_factory=dict)


@dataclass
class PrivilegePreScreen:
    trustedActorCandidates: int = 0
    untrustedActorCandidates: int = 0
    unknownActorCandidates: int = 0


@dataclass
class ExploitPrep(_Artefact):
    candidates: list[ExploitCandidate] = field(default_factory=list)
    privilegePreScreen: PrivilegePreScreen = field(default_factory=PrivilegePreScreen)
    # Notes carried forward when the consumed test-results.json was degraded (test
    # runners skipped/absent with no violations), so the absence of Phase-5
    # violation candidates is recorded as "unknown", not "nothing to exploit".
    # Empty by default. (#1279)
    coverageLimitations: list[str] = field(default_factory=list)


# ── Phase 6B — Semi-Automated Validation ─────────────────────────────────


@dataclass
class RedTeamCheck:
    question: str = ""
    category: str = ""
    relevant: bool = True
    #: The typed-model answer to this check (6.5, #3824): ``yes`` (the
    #: check's concern applies to this finding), ``no``, or ``unknown`` below
    #: the confidence bar. The checklist was a prompt nothing answered, so it
    #: was never a recorded result. A diagnostic for the agent and for 6B.5's
    #: signals: it never changes a pocRun or ``poc.verified``, and
    #: ``redTeamReason`` stays the agent's prose. ``probability`` and
    #: ``decisionId`` travel with it. All three are absent from the artefact
    #: when the model did not answer (:meth:`ExploitValidation.to_dict`).
    answer: str = ""
    probability: float = 0.0
    decisionId: str = ""


@dataclass
class RedTeamChecklist:
    candidateId: str = ""
    checks: list[RedTeamCheck] = field(default_factory=list)


@dataclass
class CompilationResult:
    candidateId: str = ""
    scaffoldPath: str = ""
    compiled: bool = False
    errors: str = ""
    #: compiled | failed | unknown. `compiled` is a boolean and so cannot say
    #: "the build never produced a verdict for this scaffold". A build killed by
    #: its own timeout recorded `compiled: false` with `errors: "forge killed by
    #: signal 15"`, which reached triage as the only `discard` on the run -- for
    #: a PoC that compiles and passes when run on its own. A non-compile signal
    #: must never demote a candidate. (#3438)
    status: str = "unknown"


@dataclass
class IncentiveScreen:
    candidateId: str = ""
    profitable: str = ""
    capitalRequired: str = ""
    repeatable: str = ""
    scalesWithTvl: str = ""
    notes: str = ""
    #: The typed-model repeatability answer (6.6, #3829) beside the label
    #: rule it replaced. ``profitable`` is never a model question. Absent
    #: when the model did not run.
    jev: dict = field(default_factory=dict)


@dataclass
class ValidatedCandidate:
    candidateId: str = ""
    title: str = ""
    verdict: str = ""
    confidenceSignals: int = 0
    classificationValidated: bool = False
    notes: str = ""
    #: The typed-model triage signal (6.7, #3833): the "is a runnable exploit
    #: likely to demonstrate this?" Noul listed among the signals, and the
    #: verdict-order Score. Recorded beside the count, never folded into it:
    #: the weight stays at zero until bugbench has measured it. Absent when
    #: the model did not run.
    jev: dict = field(default_factory=dict)


@dataclass
class MeasuredDelta:
    """One before/after pair a passing PoC logged. (#3533)

    The economics lane assumes profit arrives via a priced swap. For
    mint-from-nothing and accounting-drain bugs it arrives as a direct balance
    delta — easier to measure, not harder — and this is that measurement,
    carried in the protocol's own units and never relabelled USD.
    """

    label: str = ""
    before: float = 0.0
    after: float = 0.0
    delta: float = 0.0


@dataclass
class PocRun:
    """Whether a candidate's PoC test actually RUNS green. (#3531, #3532)

    ``compiled`` was the only PoC signal the phase produced, and it carries no
    information: the scaffold is generated to compile before anything is
    implemented, so ``compiled: true`` on 142 sentinels read as 142 validated
    exploits. This is the signal that means something.
    """

    candidateId: str = ""
    path: str = ""
    command: str = ""
    #: passing | rejected | failing | not-implemented | unknown. ``rejected``
    #: ran green and failed a gate, so its green is not a demonstration
    #: (AUDIT-204/205). ``unknown`` when forge is
    #: absent, the run was skipped, or the output carried no verdict — never
    #: collapsed into ``failing``, because "we did not run it" and "it does not
    #: reproduce" are opposite conclusions about a finding.
    status: str = "unknown"
    #: How many tests the run executed. Zero with a green exit is a filter that
    #: matched nothing, not a passing PoC. (#3530)
    testsExecuted: int = 0
    #: Before/after pairs recovered from the PoC's own logs. This is where the
    #: economics lane's numbers actually come from on an accounting-bug
    #: protocol: profit arrives as a direct balance delta, not through a priced
    #: swap, and p6 already produces the figure the ledger wants. (#3533)
    measuredDeltas: list[MeasuredDelta] = field(default_factory=list)
    #: ``lint`` / ``counterfactual`` / ``fork`` → pass | fail | unknown. Empty
    #: when the PoC never ran green, so no gate was reached.
    gates: dict = field(default_factory=dict)
    #: ``{gate, rule, file, line, message}`` for every gate that did not pass.
    gateFindings: list[dict] = field(default_factory=list)
    #: What the gates took on the author's word, for the reviewer to judge.
    gateDeclarations: list[str] = field(default_factory=list)
    notes: str = ""


@dataclass
class TenderlySimulationResult:
    candidateId: str = ""
    simulationUrl: str = ""
    success: bool = False
    gasUsed: int = 0
    assetChanges: list[dict] = field(default_factory=list)
    stateDiff: list[dict] = field(default_factory=list)
    errorMessage: str = ""
    notes: str = ""


@dataclass
class ExploitValidation(_Artefact):
    redTeamChecklists: list[RedTeamChecklist] = field(default_factory=list)
    compilationResults: list[CompilationResult] = field(default_factory=list)
    incentiveScreens: list[IncentiveScreen] = field(default_factory=list)
    validatedCandidates: list[ValidatedCandidate] = field(default_factory=list)
    #: Per-candidate `forge test` verdicts over the implemented PoCs. The only
    #: PoC signal in this artefact that is evidence of anything. (#3531)
    pocRuns: list[PocRun] = field(default_factory=list)
    tenderlySimulations: list[TenderlySimulationResult] = field(
        default_factory=list
    )

    def to_dict(self) -> dict:
        d = _Artefact.to_dict(self)
        # The 6.5 answer fields exist only beside a model answer, so a run
        # without TYPESAFE_API_KEY writes the checklist bytes it always did.
        # (#3824)
        for cl in d.get("redTeamChecklists") or []:
            if isinstance(cl, dict):
                cl["checks"] = [
                    {k: v for k, v in c.items()
                     if c.get("answer") or k not in _RED_TEAM_ANSWER_KEYS}
                    if isinstance(c, dict) else c
                    for c in cl.get("checks") or []
                ]
        return d


#: RedTeamCheck keys a keyless run never writes. (#3824)
_RED_TEAM_ANSWER_KEYS = ("answer", "probability", "decisionId")


# ── Phase 6C — Manual Exploit Development ────────────────────────────────


@dataclass
class PoCInfo:
    file: str = ""
    command: str = ""
    expectedOutput: str = ""
    #: True only when the command was actually executed and the test passed.
    #: A populated `command` used to be the whole claim, and it was stamped from
    #: the candidate's *scaffold* path -- a test whose body is
    #: `revert("PoC not implemented")`. So a report shipped claiming
    #: demonstration for findings that were never demonstrated, and `validate`
    #: passed clean because the field was populated and the file existed. This
    #: is the framework's central promise ("every reported bug ships with a
    #: runnable PoC"), so the claim has to be checkable rather than asserted.
    #: (#3487)
    verified: bool = False
    #: True when `file` points at a generated scaffold that is still
    #: unimplemented. Recorded rather than blanked: the reviewer needs the path
    #: to go and write the exploit. It is the `command` that must not exist,
    #: because a command is an invitation to run it.
    scaffold: bool = False
    #: Why a runnable exploit is genuinely N/A for this finding (informational,
    #: gas/QA, trusted-admin, no-loss-path, latent). Set means "correctly has no
    #: PoC"; empty with no command means "unproven". (#3488)
    notApplicableReason: str = ""
    #: Before/after pairs the passing PoC measured. Carried from the 6B.2b run
    #: so the economics lane can size an attack from a measured balance delta
    #: instead of a price model that does not fit the protocol's bug class.
    #: (#3533)
    measuredDeltas: list[MeasuredDelta] = field(default_factory=list)
    #: Gate results from the 6B.2b run that verified this PoC. (AUDIT-204/205)
    gates: dict = field(default_factory=dict)


@dataclass
class FindingEconomics:
    profitable: bool = False
    capitalRequired: str = ""
    repeatable: bool = False
    scalesWithTVL: bool = False
    #: Whether the three booleans above were MEASURED. They are booleans, so an
    #: unresolved screen serialised as `profitable: false` -- a positive claim of
    #: non-profitability derived from an unknown, sitting in the same object as
    #: `capitalRequired: "unknown"`, which reports the unknown correctly. On the
    #: run that motivated this, all 100 findings read `profitable: false` and at
    #: least 14 were PoC-measured drains. False here means the booleans are
    #: defaults and carry no verdict. (#3439)
    determined: bool = False
    #: What decided them, when something did (e.g. `incentive-screen`).
    source: str = ""
    #: `extraction` | `destruction` | `transfer` | `""`. A profit-keyed boolean
    #: cannot express DESTRUCTION: a permanent freeze of 100% of AMM TVL has
    #: exactly zero attacker profit and is legitimately High on impact, so
    #: `profitable: false` is literally true there and means the opposite of
    #: what a consumer infers. Naming the outcome lets a zero-profit freeze rank
    #: on impact instead of being scored unprofitable and losing confidence for
    #: it. (#3492)
    outcome: str = ""
    notes: str = ""
    #: The typed-model outcome answer (6.9, #3841), written only when
    #: ``outcome`` was blank. Absent when the model did not run.
    jev: dict = field(default_factory=dict)


@dataclass
class ValidatedFinding:
    id: str = ""
    title: str = ""
    status: str = "proven"
    #: The severity of the p4 finding this candidate traces back to, joined on
    #: `sourceId`. The records carried no severity at all, so p7 severity-prep
    #: had nothing to key off and the whole ladder had to be rebuilt from
    #: scratch, even though every finding's source already had one. (#3439)
    severity: str = ""
    classification: str = ""
    rootCause: str = ""
    impact: str = ""
    preconditions: list[str] = field(default_factory=list)
    callSequence: list[str] = field(default_factory=list)
    invariantViolated: str = ""
    #: Which invariant ids must ALREADY be violated for this finding to work,
    #: drawn from the same closed p2/p5 vocabulary `invariantViolated` uses.
    #:
    #: `invariantViolated` was already a typed `provides` -- "this finding
    #: produces the state: X is violated" -- authored on 30 of 30 poc-verified
    #: findings on the reported run. A directed graph needs both endpoints and
    #: the pipeline only ever authored ONE, so exploit chaining fell back to
    #: intersecting bags of English words for the requires side and linked
    #: findings on `material`, `that` and `with`. This is the missing half, and
    #: it makes the edge relation exact with no NLP at all.
    #:
    #: `["none (self-contained)"]` is a DECISION and must be written when it is
    #: true. An unauthored field and "this attack needs nothing broken first"
    #: are opposite claims that both render as `[]`, which is the same failure
    #: as the p2 invariant expressions: the field existed, nothing asked for
    #: it, so it stayed empty and the emptiness read as an answer. (#3695)
    requiresBroken: list[str] = field(default_factory=list)
    poc: PoCInfo = field(default_factory=PoCInfo)
    economics: FindingEconomics = field(default_factory=FindingEconomics)
    redTeamReason: str = ""
    sourcePhase: str = ""
    sourceId: str = ""
    # Carried from the 6A ExploitCandidate so P7 can resolve the access level
    # (privileged vs permissionless) — 7A reads these off the finding. (#1178)
    requiredActor: str = ""
    actorTrustLevel: str = ""
    privilegeFlag: str = ""
    #: The schema-checked carve-out that admitted a finding with no exploit.
    nonExploit: dict = field(default_factory=dict)
    #: Set on an ``unproven`` row only: what is missing before it is a finding.
    unprovenReason: str = ""
    #: Typed-model answers about this finding: the 6.8 "runnable exploit
    #: genuinely N/A?" pre-score and its reason class (#3838), and the 6.10
    #: author-field records an apply carried in (#3847). Never a status: the
    #: N/A branch is still decided by a documented reason. Absent when the
    #: model did not run.
    jev: dict = field(default_factory=dict)


@dataclass
class DiscardedCandidate:
    id: str = ""
    title: str = ""
    reason: str = ""
    sourcePhase: str = ""
    sourceId: str = ""
    #: The 6.8 N/A pre-score for a discarded candidate (#3838): a candidate
    #: the model reads as genuinely N/A is a graduation the agent may want to
    #: document, never one the model makes. Absent when the model did not run.
    jev: dict = field(default_factory=dict)


@dataclass
class ValidatedFindings(_Artefact):
    #: Only what ``validation_gate.admission_error`` admits: a PoC that ran green
    #: and passed every gate, a verified pack receipt, or a valid carve-out.
    findings: list[ValidatedFinding] = field(default_factory=list)
    #: Judged worth pursuing, not demonstrated. Kept beside the findings because
    #: a bug nobody has proved yet must stay visible. (AUDIT-201)
    unproven: list[ValidatedFinding] = field(default_factory=list)
    discarded: list[DiscardedCandidate] = field(default_factory=list)


# ── Phase 6.7 — Chained / Multi-step Exploit Construction ────────────────


@dataclass
class ChainStep:
    """One ordered step in a multi-step exploit chain."""

    order: int = 0
    findingId: str = ""
    title: str = ""
    # enabler | pivot | extractor | unclassified. `unclassified` is a step whose
    # finding carries no classification at all, kept distinct from `pivot` so an
    # absent role is never rendered as a decided one (#3695).
    role: str = ""
    classification: str = ""
    action: str = ""
    precondition: str = ""
    postcondition: str = ""
    callSequence: list[str] = field(default_factory=list)
    #: `validated` | `unproven` | `candidate`. Not the file the finding came
    #: from: `validated-findings.json` is a mixed set (6B writes `proven` for a
    #: green PoC and `investigation` for what it could not demonstrate), so a
    #: step whose own record says it was never demonstrated reads `unproven`
    #: however it arrived. (#3763)
    provenance: str = "validated"
    #: Typed-model records for this step (#3860): the ``role`` Choice beside
    #: the class-table role, and ``enables``, the candidate-edge Noul from the
    #: previous step. A filter, never a link: ``linkage`` is set only by an
    #: executed transition (#3696). Absent when the model did not run.
    jev: dict = field(default_factory=dict)


@dataclass
class ExploitChain:
    """A ranked, ordered attack chain composed from >= 2 findings."""

    id: str = ""
    title: str = ""
    steps: list[ChainStep] = field(default_factory=list)
    combinedSeverity: str = ""
    combinedImpact: str = ""
    rationale: str = ""
    pocScaffoldPath: str = ""
    #: How many of this chain's step transitions were VERIFIED — an earlier
    #: step's postcondition actually supplies the later step's precondition —
    #: versus assumed from the initial world state, versus unchecked because
    #: the finding carried no structured precondition at all.
    #: `{"verified": N, "assumed": N, "unconstrained": N, "refuted": N,
    #: "transitions": N, "grounded": bool, "linkingAtoms": [...]}`.
    #: Escalating severity is a claim that step N enables step N+1; with every
    #: step unconstrained that claim has no basis, and 22 of 23 chains were
    #: rated critical while `optimal_exploit_chains`, which does check
    #: capability validity, returned 0 chains from the same 70 findings.
    #: (#3490)
    #:
    #: `refuted` is only reachable on code-grounded atoms, and it is the
    #: measurement the counter never had. Over prose tokens the check could
    #: come back "verified" or "nothing to check" and nothing else -- every
    #: pair of findings on one protocol shares SOME English word -- so
    #: `unconstrained` absorbed 222 of 257 transitions and the remaining 19
    #: "verified" ones were verified on words like `which`. `grounded` says
    #: which substrate produced these numbers, and `linkingAtoms` shows WHAT
    #: joined the steps so a reader can judge the edge instead of the count.
    #: (#3693, #3694)
    linkage: dict = field(default_factory=dict)
    #: Whether the chain's severity is a CHAIN verdict or an inherited member
    #: grade. #3490's guard holds an entirely-unconstrained chain at max member
    #: severity, correctly — but `combinedSeverity` stayed a plain severity
    #: string, so 46 chains read "high" and the only disclaimer lived inside a
    #: free-text `rationale` no structured consumer parses. p7 is the intended
    #: reader of exactly this field. (#3607)
    escalated: bool = False
    #: How `combinedSeverity` was arrived at: `capability-to-impact`,
    #: `enabler-unlocks-extractor`, `max-member-severity`,
    #: `max-member-severity (linkage unverified)`,
    #: `max-member-severity (composition unevidenced)`,
    #: `max-member-severity (transition unchecked)`,
    #: `max-member-severity (chain membership decided by id order)`.
    #: (#3607, #3761, #3762, #3765)
    severityBasis: str = ""
    #: Whether the chain carries NO evidence of composition: not one transition
    #: verified, and not one step upstream of the terminal one states a
    #: precondition or a call sequence, so the only thing joining these findings
    #: is a shared code token and the tier order. #3490's guard only caught the
    #: case where the linkage check had nothing to read at ALL; a chain whose
    #: terminal step alone states a precondition escaped it and escalated. On
    #: the reported run 13 chains escalated that way, 8 of them to Critical,
    #: over 250 enabler steps that carry neither a precondition nor a call
    #: sequence. The counter is in `linkage`; this is the verdict a structured
    #: consumer (p7, p8) reads without re-deriving it. (#3761)
    speculative: bool = False
    #: The 6.13 substantiation Score (#3866), used only to break a tie after
    #: ``linkage.verified`` and severity. Absent when the model did not run.
    jev: dict = field(default_factory=dict)


@dataclass
class ExcludedChainNode:
    """A finding held out of the chain pool, and why. (#3440)"""

    id: str = ""
    title: str = ""
    reason: str = ""
    #: The 6.12 self-refutation Noul when the exclusion rested on the text of
    #: the finding (#3860). Absent when the model did not run.
    jev: dict = field(default_factory=dict)


@dataclass
class ExploitChains(_Artefact):
    chains: list[ExploitChain] = field(default_factory=list)
    #: The chain-quality metrics, computed every run and gated on. Transitions
    #: executed, the share of chains leaning on one finding as enabler,
    #: stopword-linked edges, how much of the pool is poc-verified, and whether
    #: the atoms were code-grounded at all -- plus `publishable`, which is
    #: false with a reason until every transition has been executed.
    #:
    #: Every one of these was already at its failing value on the run that
    #: prompted it (one finding was the enabler in 46 of 68 chains, 0% of
    #: transitions executed, edges resting on `material` and `that`), and
    #: nothing computed them, so the artefact read as a successful pass. A
    #: metric nobody computes cannot regress, which is why this is emitted
    #: unconditionally rather than on request. (#3698)
    scorecard: dict = field(default_factory=dict)
    #: Findings held OUT of the chain pool, with the reason. Enabler selection
    #: had no relevance filter, so refuted findings and informational register
    #: entries were stapled onto real extractors purely for sharing a code
    #: token -- turning a one-step critical drain into a six-step epic and
    #: burying the one genuinely compositional finding among 49 padded ones.
    #: Recorded rather than silently dropped. (#3440)
    excludedNodes: list[ExcludedChainNode] = field(default_factory=list)
    notes: str = ""
    #: Typed-model records for the chain pool (#3860): ``edges``, every
    #: token-admitted pair the "A enables B?" Noul was asked about and whether
    #: it was offered, and ``exclusion``, the nodes a text exclusion would
    #: have held out that the model read as not refuted. Absent when the model
    #: did not run.
    jev: dict = field(default_factory=dict)


@dataclass
class OptimalExploitChains(_Artefact):
    """Impact-optimal exploit chain(s) composed by the clingo ASP solver (#2011).

    The heuristic ``ExploitChains`` enumerates and ranks; this carries the
    *optimal* chain(s) under an explicit objective (maximise escalation impact,
    then minimise steps), each a reused :class:`ExploitChain`.
    """

    # "run" = the solver searched a model that could express a chain.
    # "degraded" = clingo ran and returned nothing because the capability model
    # admitted no transition between ANY two findings, so there was no search
    # space. That is UNDETERMINED, not a negative verdict, and it used to be
    # reported as `status: "run", chains: [], notes: "no capability-valid chain
    # among N finding(s)"` -- which reads as "we looked and there are none".
    # A chain of length >= 2 is satisfiable exactly when one admissible
    # transition exists (any longer chain's 2-prefix is itself a valid chain),
    # so `chains: []` and `admissibleTransitions: 0` are the same fact and the
    # 0 could never have been a considered negative. (#3693)
    status: str = "run"                            # run | degraded | skipped
    solver: str = "clingo"
    # Set (status="skipped") when clingo is absent — graceful degradation;
    # set (status="degraded") when the capability model was vacuous.
    skippedReason: str = ""
    chains: list[ExploitChain] = field(default_factory=list)
    objectiveImpact: int = 0                        # best total escalation weight
    findingsConsidered: int = 0
    #: Why the search space was the size it was: the `provides` / `requires`
    #: encoding's own census. Present so a caller can tell "the model could
    #: express transitions and none composed" from "the model could express
    #: nothing", which the chain count alone cannot say. (#3490)
    capabilityModel: dict[str, object] = field(default_factory=dict)
    #: The chain-quality metrics and the publication gate. See
    #: :attr:`ExploitChains.scorecard`. This is the lane that makes the
    #: compositional claim, so this is the lane whose `publishable` matters:
    #: a chain here is severity-bearing only at 100% executed transitions.
    #: (#3698)
    scorecard: dict = field(default_factory=dict)
    notes: str = ""


# ── Phase 6.3 — Profitability Ledger (incentive-to-exploit) ──────────────
#
# A large fraction of class-22 (and 4.16) economic gaps are undecidable only
# *as prose*: once the relevant parameters are extracted each reduces to the
# inequality ``attack_profit > attack_cost``. A LedgerEntry records one such
# row for a declared trust assumption / attack, turning "not statically
# decidable" into a checkable margin. This is quantitative evidence (a margin),
# not a boolean detector. (#1618)


@dataclass
class LedgerEntry:
    """One profitability-ledger row: attack cost vs attack profit for a
    declared trust assumption / attack.

    ``margin`` is ``attackProfit - attackCost`` (positive means the attack pays
    for itself). ``flagged`` is set by the engine when the row's inputs were
    quantified *and* ``attackProfit >= attackCost * safetyFactor``. ``inputs``
    records the raw parameters (and their source: artefact / on-chain /
    default) that fed the estimate, so a row is auditable and reproducible.
    ``confidence`` is a coarse ``low | medium | high`` reflecting how grounded
    those inputs are.
    """

    assumption: str = ""
    attackCost: float = 0.0
    attackProfit: float = 0.0
    margin: float = 0.0
    inputs: dict = field(default_factory=dict)
    confidence: str = "low"  # low | medium | high
    flagged: bool = False
    #: The exploit candidate this row prices, when it prices one. The ledger
    #: emitted a single generic "drain direct custody" row regardless of finding
    #: count -- one row on a 70-finding run -- so every downstream ranker had
    #: nothing to order and `exploit_frontier` returned 0 entries from 23
    #: chains. A ranking needs one row per thing being ranked. (#3489)
    findingId: str = ""
    #: `extraction` | `destruction` | `transfer` | `""`. A ledger keyed on
    #: profit alone cannot express a freeze: zero attacker profit, 100% of TVL
    #: destroyed permanently, legitimately High on impact. (#3489, #3492)
    outcome: str = ""
    #: Whether `attackCost` / `attackProfit` above were actually QUANTIFIED.
    #: They are floats defaulting to 0.0, so a finding whose economics were
    #: never measured produced a row reading `0.0 / 0.0` -- and the engine's
    #: `attackProfit >= attackCost * safetyFactor` is `0.0 >= 0.0`, i.e. TRUE.
    #: Eleven undetermined rows were flagged as profitable attacks beside one
    #: real parametric row, including a pure griefing freeze with no attacker
    #: revenue at all, and `notes` reported "12 of 12 row(s) flagged: attack
    #: profit clears attack cost". Nothing but `confidence: low` distinguished
    #: "measured, and it is profitable" from "never measured". Same role as
    #: `FindingEconomics.determined` (#3439), which is where these rows' inputs
    #: come from. False means the numbers are defaults and carry no verdict --
    #: neither profitable nor unprofitable, UNDETERMINED. (#3690)
    determined: bool = True


@dataclass
class ProfitabilityLedger(_Artefact):
    """Container artefact folding every estimator's :class:`LedgerEntry` rows.

    ``safetyFactor`` is the (configurable) multiple of attack cost that profit
    must clear to be flagged. ``unit`` names the value unit every cost/profit is
    denominated in (default USD). ``estimatorsRun`` lists the estimator names
    that contributed, and ``coverageLimitations`` records why an estimator
    produced nothing / degraded (e.g. ``cast`` absent offline) so an empty row
    set reads as "unknown", not "safe".
    """

    entries: list[LedgerEntry] = field(default_factory=list)
    safetyFactor: float = 1.0
    unit: str = "USD"
    flaggedCount: int = 0
    #: Rows whose cost/profit were never quantified (`LedgerEntry.determined`
    #: false). They are NOT flagged and they are NOT "not profitable": they are
    #: unpriced. Reported beside `flaggedCount` so a consumer reading a count
    #: cannot mistake unmeasured rows for measured profitable ones. (#3690)
    undeterminedCount: int = 0
    estimatorsRun: list[str] = field(default_factory=list)
    coverageLimitations: list[str] = field(default_factory=list)
    notes: str = ""
    #: The 6.14 trusted-set Noul (#3872), advisory beside the keyword
    #: detection. Never a row, a margin or a flag: the ledger's rows are the
    #: same with and without it. Absent when the model did not run.
    jev: dict = field(default_factory=dict)


# ── Phase 3.2.7 — the monotonicity domain (#3101) ────────────────────────
#
# Monotonicity is a property of a TRANSITION, not of a state, so the domain
# abstracts the transition relation itself. It was written and imported by
# nothing, leaving the whole family reachable only through a dynamic miner that
# needs the fuzzer to have produced the decreasing sequence. (#3367)


@dataclass
class ContractMonotonicity:
    """One contract's per-variable verdicts and the three things they feed.

    ``checkedArithmetic`` is read from the pragma and gates the whole contract:
    under a wrapping pragma no direction survives an overflow, so the domain
    skips rather than reporting one that holds only until it wraps.

    ``withheld`` is the honest half. A variable the domain cannot speak about
    (assembly writes it, a delegatecall may, its type is outside the fragment)
    is listed with the reason rather than joined to a direction it cannot
    support.
    """

    contract: str = ""
    file: str = ""
    checkedArithmetic: bool = False
    status: str = "skipped"      # run | skipped
    skippedReason: str = ""
    entryPoints: list[str] = field(default_factory=list)
    variables: list[dict] = field(default_factory=list)
    candidates: list[dict] = field(default_factory=list)
    reviewLeads: list[dict] = field(default_factory=list)
    monitorSeeds: list[dict] = field(default_factory=list)
    withheld: list[dict] = field(default_factory=list)
    notes: str = ""


@dataclass
class Monotonicity(_Artefact):
    """Monotonicity verdicts across the target, split by who consumes them.

    ``candidates`` join the Houdini pool, ``reviewLeads`` are p4 questions about
    a name that promises a direction the code does not hold, and
    ``monitorSeeds`` lower to p10 per-block monitors. One producer, because they
    are three readings of one analysis.
    """

    status: str = "skipped"      # run | skipped
    skippedReason: str = ""
    contractsAnalyzed: int = 0
    contracts: list[ContractMonotonicity] = field(default_factory=list)
    candidates: list[dict] = field(default_factory=list)
    reviewLeads: list[dict] = field(default_factory=list)
    monitorSeeds: list[dict] = field(default_factory=list)
    #: Contracts that CONTAIN wrapping arithmetic: a pre-0.8 pragma, or an
    #: `unchecked` block the analysis had to treat as opaque.
    #:
    #: This used to be `[c for c in contracts if not c.checkedArithmetic]` —
    #: the pragma verdict, and nothing else. On a 0.8.4 target with 13
    #: deliberate `unchecked` blocks it was therefore `[]`, while the artefact's
    #: own evidence records said "writes inside an unchecked block" on the very
    #: writes the flagship bug corrupts. An operator scanning for "does this
    #: contract wrap" read `[]` and moved on. (#3652)
    wrappingArithmetic: list[str] = field(default_factory=list)
    #: The pragma half on its own: contracts with no monotonicity verdict AT
    #: ALL because a wrapping pragma gates the whole contract. Kept separate
    #: because "the domain skipped this contract" and "this contract wraps
    #: somewhere" are different questions.
    preCheckedArithmeticPragma: list[str] = field(default_factory=list)
    notes: str = ""


# ── Phase 9.6 — mechanical remediations as patches (#2098) ───────────────
#
# The mechanical subset of a recommendation is a structural rewrite a machine
# can apply exactly. `autofix.py` implemented the applier and was imported by
# nothing, so every fix stayed prose a human retypes. (#3367)


@dataclass
class FilePatch:
    """A unified diff for one file, and which rules produced it."""

    file: str = ""
    rulesApplied: list[str] = field(default_factory=list)
    diff: str = ""
    hunks: int = 0
    #: ``{sites: [...]}``: the typed model's "is this match the bug?" answer per
    #: rewrite site in this file, and whether the site was rewritten (#3816).
    jev: dict = field(default_factory=dict)


@dataclass
class UnmatchedRule:
    """A rule that produced no patch, and which of the two reasons it was.

    "A finding justified this rule and the code did not have the shape" and "no
    finding named this class" are different facts: the first says the mechanical
    fix does not fit, the second says the gate held. Merging them would make a
    rule that never fires indistinguishable from one that never applied.
    """

    id: str = ""
    description: str = ""
    reason: str = ""


@dataclass
class AutofixPatch(_Artefact):
    """Mechanical remediation patches, emitted and deliberately not applied.

    ``engineAvailable`` is False when neither Comby nor ast-grep is installed
    and the pure-Python applier produced the diff: still a real patch, but
    textual rather than AST-precise, which a reader must know before applying.
    """

    status: str = "skipped"     # run | skipped
    skippedReason: str = ""
    engine: str = ""            # comby | ast-grep | pure-python
    engineAvailable: bool = False
    patches: list[FilePatch] = field(default_factory=list)
    filesPatched: int = 0
    rulesFired: list[str] = field(default_factory=list)
    unmatchedRules: list[UnmatchedRule] = field(default_factory=list)
    #: A dependency the emitted rewrite needs and the target does not have. A
    #: `safeTransfer` rewrite on a repo with no SafeERC20 anywhere does not
    #: compile: `safeTransfer` is not a member of the declared token type. The
    #: patch is still emitted, because the rewrite is the right shape, but it is
    #: not applicable as written and must say so. (#3543)
    dependencyGap: str = ""
    #: not-attempted | pass | fail. An emitted patch that was never compiled is
    #: a SUGGESTION, and presenting it as a fix is the claim this field exists to
    #: stop. (#3543)
    compiled: str = "not-attempted"
    notes: str = ""
    #: ``{sites: [...]}``: every site the model was asked about, including those
    #: in files left with no patch because no site was confirmed (#3816).
    jev: dict = field(default_factory=dict)


# ── Phase 5B.9 — concolic seeds past the coverage wall (#2112) ───────────
#
# The fuzzer stalls at a guard it will not stumble onto, and the campaign still
# reports "no violations" from in front of it. `concolic.py` modelled the
# fuzz-then-solve loop and was imported by nothing. (#3367)


@dataclass
class SolvedSeed:
    """A concrete input that crosses a guard the fuzzer kept missing."""

    var: str = ""
    value: str = ""
    branch: str = ""
    solvedBy: str = "interval"    # interval | halmos | hevm


@dataclass
class UnsolvedBranch:
    """A guard that produced no seed, and which of the two reasons it was.

    An empty interval means no input satisfies the guard, which is unreachable
    code and a finding about the contract. Outside-the-fragment means the
    solver could not decide it and a symbolic engine must. Neither is a seed,
    and neither is silence.
    """

    branch: str = ""
    guard: str = ""
    reason: str = ""


@dataclass
class CoverageObservation:
    """One measurement of the unreached-function set, for the plateau series.

    ``measurementId`` identifies the upstream artefact *as written* (its name
    plus its last-write time), which is what separates a genuine re-measurement
    from re-reading a file nobody regenerated. Only a new id extends the series,
    so a plateau is never inferred from a round that never happened. ``reached``
    counts how many of the first observation's unreached functions have since
    been covered, so the series grows in the direction ``plateaued()`` reads.
    (#3432)
    """

    measurementId: str = ""
    source: str = ""
    uncovered: int = 0
    reached: int = 0


@dataclass
class ConcolicSeeds(_Artefact):
    """Inputs solved for the branches a fuzz campaign never reached.

    ``status`` separates three states that a boolean would collapse: ``run``
    (a plateau was detected and the guards were solved), ``still-growing`` (the
    supplied history shows the fuzzer is still finding coverage, so solving is
    premature), and ``no-history`` (nobody said either way, because nothing in
    the pipeline records a per-round coverage series).
    """

    status: str = "skipped"   # run | still-growing | no-history | skipped
    skippedReason: str = ""
    plateaued: bool = False
    coverageHistory: list[int] = field(default_factory=list)
    #: Which producer's artefact named the unreached functions, and every
    #: producer that was looked for. Gating on the p8 dashboard alone made this
    #: tool skip on every correctly ordered run, so it now reads the p3/p4
    #: artefacts the dashboard reduces; recording which one answered keeps that
    #: fallback visible instead of silent. (#3432)
    coverageSource: str = ""
    coverageSourcesSeen: list[str] = field(default_factory=list)
    #: The per-round coverage series this tool accumulates in its own artefact,
    #: because nothing else in the pipeline records one. An observation is
    #: appended only when the upstream artefact was re-written since the last
    #: run, so "re-measured and unchanged" (a real plateau) stays distinct from
    #: "nobody re-measured" (not a plateau at all). (#3432)
    coverageObservations: list[CoverageObservation] = field(default_factory=list)
    uncoveredFunctions: list[str] = field(default_factory=list)
    candidateBranches: list[str] = field(default_factory=list)
    seeds: list[SolvedSeed] = field(default_factory=list)
    deadBranches: list[UnsolvedBranch] = field(default_factory=list)
    needsSymbolic: list[UnsolvedBranch] = field(default_factory=list)
    notes: str = ""


# ── Phase 10.9 — budgeted monitor placement (#2092) ──────────────────────
#
# Which monitors to run under a finite budget is a maximum-coverage problem.
# `logic/monitor_placement.py` solved it and was imported by nothing, so the
# choice stayed manual and the unwatched set was never written down. (#3367)


@dataclass
class MonitorCandidate:
    """One proposed monitor, priced, with the value flows it names.

    ``cost`` is a proxy derived from ``type`` and ``costBasis`` says which type
    it came from; nothing in the pipeline measures what a monitor costs to run,
    so ``costMeasured`` is False on every row. ``covers`` is a NAME match
    against the value flows, which under-reports rather than over-reports: a
    monitor that watches a flow without naming it reads as not covering it.
    """

    id: str = ""
    source: str = ""          # monitoring-plan | monitor-patterns
    type: str = ""
    tool: str = ""
    severity: str = ""
    cost: int = 0
    costBasis: str = ""
    #: Always False. The field exists so a consumer cannot spend against this
    #: budget without meeting the word that says the prices are estimated.
    costMeasured: bool = False
    covers: list[str] = field(default_factory=list)
    #: Typed-decision answers (row 10.11, flow coverage per pair and the cost tier) beside the value they fed; absent
    #: without TYPESAFE_API_KEY, so a keyless artefact is unchanged. (#3894)
    jev: dict = field(default_factory=dict)


@dataclass
class UncoveredFlow:
    """A value path left unwatched, and which of the two reasons it was.

    "No monitor names this flow" is a gap in the monitor set; "a monitor covers
    it but the budget did not reach it" is a gap in the budget. They call for
    opposite actions, so they are never merged into one silent absence.
    """

    flow: str = ""
    reason: str = ""
    coveredBy: list[str] = field(default_factory=list)


@dataclass
class MonitorPlacement(_Artefact):
    """The monitor set chosen under a cost budget, and what it leaves unwatched."""

    status: str = "skipped"      # run | skipped
    skippedReason: str = ""
    budget: int = 0
    spent: int = 0
    withinBudget: bool = False
    fullCoverage: bool = False
    flows: list[str] = field(default_factory=list)
    chosen: list[MonitorCandidate] = field(default_factory=list)
    rejected: list[MonitorCandidate] = field(default_factory=list)
    covered: list[str] = field(default_factory=list)
    uncovered: list[UncoveredFlow] = field(default_factory=list)
    notes: str = ""


# ── Phase 6.9 — the Pareto frontier over the exploit set (#2095) ─────────
#
# The two existing optimizers scalarize to net profit and return one winner.
# `logic/pareto.py` computed the whole non-dominated set and was imported by
# nothing, so the trade-off an auditor reasons over had no artefact. (#3367)


@dataclass
class FrontierEntry:
    """One exploit placed on (or off) the frontier, with the axes it was placed by.

    ``profit`` and ``capital`` come from the profitability ledger and are
    measured. ``detectability`` does NOT: nothing in the pipeline estimates it,
    so it is a structural proxy over the chain's own steps and
    ``detectabilityBasis`` records what drove the number. A reader who disagrees
    with the proxy can see exactly what it counted.

    ``dominatedBy`` names every exploit that beats this one on all three axes.
    Empty means nothing dominates it, which is what puts it on the frontier.
    """

    id: str = ""
    title: str = ""
    profit: float = 0.0
    capital: float = 0.0
    detectability: int = 0
    detectabilityBasis: str = ""
    #: Always False. The field exists so a consumer cannot read the third axis
    #: as measured without meeting the word that says it is not.
    detectabilityMeasured: bool = False
    severity: str = ""
    ledgerAssumption: str = ""
    confidence: str = "low"
    onFrontier: bool = False
    dominatedBy: list[str] = field(default_factory=list)
    #: The 6.13 detectability Score (#3866), beside the structural proxy it
    #: does not replace, and labelled a proxy itself: nothing measures how
    #: visible an attack is. The frontier is still taken on ``detectability``.
    #: Absent when the model did not run.
    jev: dict = field(default_factory=dict)


@dataclass
class UnrankedExploit:
    """A chain the frontier could not place, and why.

    A chain with no ledger row has UNKNOWN profit and capital. Defaulting those
    to zero would make it a free attack that dominates every priced one, so it
    is reported here instead of ranked.
    """

    id: str = ""
    title: str = ""
    reason: str = ""


@dataclass
class ExploitFrontier(_Artefact):
    """The Pareto-optimal exploit set over (profit, capital, detectability)."""

    status: str = "skipped"          # run | skipped
    skippedReason: str = ""
    entries: list[FrontierEntry] = field(default_factory=list)
    frontierSize: int = 0
    exploitsConsidered: int = 0
    unranked: list[UnrankedExploit] = field(default_factory=list)
    #: How many of `unranked` were dropped because their ledger row is
    #: UNDETERMINED (`LedgerEntry.determined` false), as opposed to having no
    #: ledger row at all. The frontier read `attackProfit`/`attackCost` without
    #: consulting that flag, so eleven rows whose economics were never
    #: quantified arrived as `0.0` profit at `0.0` capital -- a point no priced
    #: exploit can dominate, which put every unpriced finding on the frontier
    #: as a free, maximally profitable attack. Excluding them is only half the
    #: fix: "N exploit(s) could not be priced" has to be VISIBLE, or the
    #: exclusion is itself a silent loss. (#3706)
    unpricedCount: int = 0
    objectives: list[str] = field(default_factory=list)
    notes: str = ""


# ── Phase 6.8 — Economic attack-path search ──────────────────────────────


@dataclass
class EconomicAttackStep:
    """One step of an economic attack path.

    ``kind`` is the economic capability invoked (``flash-loan`` / ``price-move``
    / ``mint`` / ``reenter`` / ``liquidate`` / ``extract``); ``action`` is a
    human-readable description; ``source`` records where the capability came
    from (a finding id, an upstream artefact, or ``default``); ``sizedParamUsd``
    carries the optimiser-chosen size for the step when it has one (e.g. the
    flash-loan principal).
    """

    kind: str = ""
    action: str = ""
    source: str = ""
    sizedParamUsd: float | None = None


@dataclass
class EconomicAttackPath(_Artefact):
    """One ranked multi-step economic attack path with its profit ledger.

    ``netProfitUsd`` is ``grossProfitUsd`` minus every entry of ``costs``
    (flash-loan fee, gas, self-inflicted slippage, corruption). ``optimalSizeUsd``
    is the manipulation size that maximises net profit (from the sizing search);
    ``profitable`` is ``netProfitUsd > 0``. ``severity`` escalates with the sink
    impact (Critical for theft/drain/insolvency). ``confidence`` is a coarse
    ``low | medium | high`` reflecting how grounded the sizing inputs are, and
    ``poc`` is a fail-by-default PoC scaffold for the path.
    """

    id: str = ""
    pattern: str = ""
    steps: list[EconomicAttackStep] = field(default_factory=list)
    grossProfitUsd: float = 0.0
    costs: dict = field(default_factory=dict)
    netProfitUsd: float = 0.0
    optimalSizeUsd: float = 0.0
    profitable: bool = False
    #: Whether the dollar fields rest on anything measured. #3313's gate wrote
    #: "profit is UNDETERMINED" into the container's `notes` and touched none of
    #: the per-path numbers, so each path still shipped `profitable: true` and a
    #: `netProfitUsd` up to `99946.0` from four parametric defaults. Prose is not
    #: a field a consumer reads. (#3606)
    determined: bool = True
    severity: str = "info"
    confidence: str = "low"
    crossRefs: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    poc: str = ""


@dataclass
class EconomicAttackPaths(_Artefact):
    """Container artefact ranking every profitable economic attack path found.

    ``patternsConsidered`` lists the attack templates the search evaluated (so an
    empty ``paths`` reads as "considered but not profitable / not applicable",
    not "not looked at"); ``coverageLimitations`` records why the search
    degraded (e.g. no flash-loan surface, offline default sizing params).
    ``maxSeverity`` is the highest per-path severity, for the p7 severity pass:
    7A.1 joins each finding to the profitable paths that cite it via
    ``EconomicAttackPath.crossRefs`` and feeds the path's severity in as an
    ``impactFloor`` (#1964), so a demonstrated, net-profitable, Critical-sink
    path raises the finding it rests on — the symmetric counterpart of the
    documented rule that an explicit "not profitable" verdict lowers it. (#2225)
    """

    paths: list[EconomicAttackPath] = field(default_factory=list)
    #: How many paths REACHED A SINK. Named separately from `profitableCount`
    #: because the two diverge exactly when nothing was measured: reaching a
    #: sink is a structural fact, profit is a claim about money. (#3606)
    pathsReachingSink: int = 0
    profitableCount: int = 0
    maxSeverity: str = "info"
    unit: str = "USD"
    #: The 6.14 per-capability Noul (#3872): for each capability the
    #: extraction detected, whether the attacker gains it, beside
    #: ``heuristicValue: true``. Advisory: it removes no capability and
    #: re-sizes no path. Absent when the model did not run.
    jev: dict = field(default_factory=dict)
    patternsConsidered: list[str] = field(default_factory=list)
    coverageLimitations: list[str] = field(default_factory=list)
    notes: str = ""


# ── Phase 6.8 — Economic portfolio optimization (Logos, #2012) ──────────


@dataclass
class EconomicOptimumEntry:
    """One attack selected into the profit-maximal portfolio."""

    assumption: str = ""
    attackCost: float = 0.0
    attackProfit: float = 0.0
    margin: float = 0.0            # net profit (attackProfit - attackCost)
    flashLoan: bool = False        # principal borrowed → ~0 upfront capital
    upfrontUsd: float = 0.0        # capital this attack ties up


@dataclass
class EconomicOptimum(_Artefact):
    """The capital-feasible attack portfolio maximising net profit (#2012).

    Where ``ProfitabilityLedger`` scores each attack independently, this uses the
    knapsack solver of Logos to pick the subset that maximises *total* net profit
    under the attacker's capital budget — flash-loanable attacks exempt from the
    capital constraint. No-ops (status ``skipped``) when Logos is absent.
    """

    status: str = "run"                    # run | skipped | undetermined
    solver: str = "logos"
    skippedReason: str = ""
    #: Whether `totalNetProfitUsd` rests on anything measured. The ledger row it
    #: is computed from carries its own `confidence` and `inputs.<name>Source`,
    #: and this tool read neither — so a `$3,000` default became a `$2,970`
    #: headline with the shape of a measurement, and there was no field in which
    #: a consumer could tell the difference without parsing prose. Mirrors
    #: `ValidatedFinding.economics`'s `determined` / `source` pair. (#3606)
    determined: bool = True
    valueSource: str = ""                  # measured | default | mixed
    selectedAttacks: list[EconomicOptimumEntry] = field(default_factory=list)
    totalNetProfitUsd: float = 0.0
    capitalUsedUsd: float = 0.0
    capitalBudgetUsd: float = 0.0
    attacksConsidered: int = 0
    unit: str = "USD"
    notes: str = ""


# ── Phase 6C — Author-field proposals (MCP prepare/apply, posture B) ──────


@dataclass
class AuthorFieldTask(_Artefact):
    """One 6C author-field drafting task handed to an MCP client's model.

    ``targetFields`` are the empty ``ValidatedFinding`` author fields the agent
    should draft; ``context`` bundles everything the agent needs to reason
    (the finding metadata, its PoC scaffold, economics, access signals, the
    matched p5 violation, and source pointers it can read from the repo).
    """

    findingId: str = ""
    title: str = ""
    classification: str = ""
    status: str = ""
    targetFields: list[str] = field(default_factory=list)
    context: dict = field(default_factory=dict)
    instructions: str = ""
    #: The typed-model proposal for ``invariantViolated`` / ``requiresBroken``
    #: (6.10, #3847) under ``proposal``, with a decision record per answer.
    #: A proposal, never a value: it reaches the finding only through
    #: ``apply_author_field_proposals``. Absent when the model did not run.
    jev: dict = field(default_factory=dict)


@dataclass
class AuthorFieldTasks(_Artefact):
    """Container of 6C author-field tasks — the *prepare* half of the posture-B
    MCP handshake. The framework emits this deterministically (no LLM call); the
    connected agent reasons over each task and returns proposals that the *apply*
    tool merges back. ``schemaHint`` documents the shape of each target field.
    """

    tasks: list[AuthorFieldTask] = field(default_factory=list)
    taskCount: int = 0
    schemaHint: dict = field(default_factory=dict)
    notes: str = ""


@dataclass
class AuthorFieldApplyResult(_Artefact):
    """Audit record of the *apply* half: which agent-proposed author fields were
    merged into ``validated-findings.json`` (fill-empty-only, never clobbering a
    confirmed value unless the caller passed ``replace``). ``applied`` lists
    ``{findingId, filledFields}``, plus ``replacedFields`` and the pre-replace
    ``previousValues`` when a correction overwrote authored prose (#3719);
    ``skipped`` records proposals that were dropped (unknown finding, or a field
    already authored) so proposed ≠ confirmed stays auditable.
    """

    applied: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    appliedCount: int = 0
    #: How many tasks `prepare` emitted, and how many of them nobody proposed
    #: on. `apply` counted only its own input, so a handshake answering 12 of
    #: its own 131 tasks reported `appliedCount: 12, skipped: 0` and closed the
    #: phase — indistinguishable from one that covered everything. (#3620)
    taskCount: int = 0
    unansweredCount: int = 0
    notes: str = ""
    #: The proposals this apply step consumed, keyed by finding id. The
    #: orchestrator wrote these into the artefact for provenance ("proposed !=
    #: confirmed stays auditable") and both entrypoint shells then rewrote the
    #: same path from `result.to_dict()` without them, so the artefact's shape
    #: depended on which entrypoint ran. Carrying the field on the model makes
    #: one shape true everywhere. (#3313)
    proposals: dict = field(default_factory=dict)


# ── Phase 2E — Invariant expressions (MCP prepare/apply, posture B) ────────


@dataclass
class InvariantExpressionTask(_Artefact):
    """One invariant an agent should give a machine-checkable Solidity form.

    Phase 2 states invariants as prose, and the ``expression`` field that Phase 5
    compiles into a harness is documented only in a dataclass comment — no skill,
    command or phase doc ever asks for one. Measured across ten engagements that
    left 983 invariants carrying 2 expressions, so p5 encoded 0 of 2705
    properties and every fuzz campaign was vacuous. This task is the missing
    request. (#3312)
    """

    invariantId: str = ""
    description: str = ""
    category: str = ""
    locus: str = ""
    targetFields: list[str] = field(default_factory=list)
    context: dict = field(default_factory=dict)
    instructions: str = ""
    #: The typed pre-score: ``encodability`` (predicate / scenario /
    #: not-encodable), ``contract`` and the candidate ``members`` it concerns,
    #: with decision ids. Triage only; nothing here is an expression. Absent
    #: when the model is off. (#3876)
    jev: dict = field(default_factory=dict)


@dataclass
class InvariantExpressionTasks(_Artefact):
    tasks: list[InvariantExpressionTask] = field(default_factory=list)
    taskCount: int = 0
    #: Invariants that already carry an expression, so no task was emitted.
    alreadyEncoded: int = 0
    schemaHint: dict = field(default_factory=dict)
    notes: str = ""


@dataclass
class InvariantExpressionApplyResult(_Artefact):
    applied: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    appliedCount: int = 0
    #: The prepare side's denominator, and what it leaves unanswered. (#3620)
    taskCount: int = 0
    unansweredCount: int = 0
    notes: str = ""
    #: What this apply step consumed, keyed by invariant id, so "proposed is not
    #: confirmed" stays auditable from the artefact alone.
    proposals: dict = field(default_factory=dict)
    #: Invariants this step RECORDED rather than filled -- ones the automated
    #: extractor never emitted. Kept separate from `applied` so "the reasoning
    #: layer found this, not spec_reconstruction" is visible in the receipt. (#3472)
    inserted: list = field(default_factory=list)


# ── Phase 7C — Severity-decision proposals (MCP prepare/apply, posture B) ──


@dataclass
class SeverityDecisionTask(_Artefact):
    """One severity-decision task: the 7A/7B signals for a finding an agent uses
    to propose a ``finalSeverity`` + written ``justification``."""

    findingId: str = ""
    title: str = ""
    targetFields: list[str] = field(default_factory=list)
    context: dict = field(default_factory=dict)
    instructions: str = ""
    #: Typed-model answers beside the values they fed, with the heuristic
    #: value each one sits beside. Empty, and dropped by ``to_dict``, when
    #: the model is off. (#3719)
    jev: dict = field(default_factory=dict)


@dataclass
class SeverityDecisionTasks(_Artefact):
    tasks: list[SeverityDecisionTask] = field(default_factory=list)
    taskCount: int = 0
    schemaHint: dict = field(default_factory=dict)
    notes: str = ""


@dataclass
class SeverityDecisionApplyResult(_Artefact):
    applied: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    appliedCount: int = 0
    #: The prepare side's denominator, and what it leaves unanswered. (#3620)
    taskCount: int = 0
    unansweredCount: int = 0
    #: Proposals that asked to change something and were DISCARDED, as opposed
    #: to ones with nothing to do. `applied: 0, skipped: 6` reads as a no-op and
    #: was a refusal, so a correction the pipeline is designed to produce (p6
    #: retracting a p7 claim) vanished silently and the retracted prose shipped
    #: to the report. (#3491)
    refusedCount: int = 0
    notes: str = ""
    #: The proposals this apply step consumed, keyed by finding id. The
    #: orchestrator wrote these into the artefact for provenance ("proposed !=
    #: confirmed stays auditable") and both entrypoint shells then rewrote the
    #: same path from `result.to_dict()` without them, so the artefact's shape
    #: depended on which entrypoint ran. Carrying the field on the model makes
    #: one shape true everywhere. (#3313)
    proposals: dict = field(default_factory=dict)


# ── Phase 8C — Report-writeup proposals (MCP prepare/apply, posture B) ─────


@dataclass
class ReportWriteupTask(_Artefact):
    """One report-writeup task: the structured finding data an agent drafts the
    report prose (title/impact/description/attackScenario/recommendation) from.
    ``kind`` is ``finding`` or ``summary`` (the executive summary / overview)."""

    id: str = ""
    kind: str = "finding"
    targetFields: list[str] = field(default_factory=list)
    context: dict = field(default_factory=dict)
    instructions: str = ""


@dataclass
class ReportWriteupTasks(_Artefact):
    tasks: list[ReportWriteupTask] = field(default_factory=list)
    taskCount: int = 0
    schemaHint: dict = field(default_factory=dict)
    notes: str = ""


@dataclass
class ReportWriteupApplyResult(_Artefact):
    applied: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    appliedCount: int = 0
    #: How many tasks `prepare` emitted, and how many of them nobody proposed
    #: on. `apply` counted only its own input, so a handshake answering 12 of
    #: its own 131 tasks reported `appliedCount: 12, skipped: 0` and closed the
    #: phase — indistinguishable from one that covered everything. (#3620)
    taskCount: int = 0
    unansweredCount: int = 0
    #: How many findings kept prose this pass DECLINED to overwrite. The
    #: declines used to collapse into nothing, so a finding where 5 of 7 fields
    #: filled looked exactly like one where all 7 did — which is how
    #: ``description`` came out un-authored on all 57 findings of a run this
    #: tool reported as a clean apply. Per-finding detail lives in each row's
    #: ``retainedFields``. (#3623)
    retainedCount: int = 0
    notes: str = ""
    #: The proposals this apply step consumed, keyed by finding id. The
    #: orchestrator wrote these into the artefact for provenance ("proposed !=
    #: confirmed stays auditable") and both entrypoint shells then rewrote the
    #: same path from `result.to_dict()` without them, so the artefact's shape
    #: depended on which entrypoint ran. Carrying the field on the model makes
    #: one shape true everywhere. (#3313)
    proposals: dict = field(default_factory=dict)


# ── Phase 9 — Root-cause fix-verdict proposals (MCP prepare/apply, posture B) ─


@dataclass
class RootCauseVerdictTask(_Artefact):
    """One fix-review task: the fix diff + the finding's root cause + the PoC
    re-run result, for an agent to judge whether the fix addresses the root
    cause or only the symptom."""

    findingId: str = ""
    commitHash: str = ""
    targetFields: list[str] = field(default_factory=list)
    context: dict = field(default_factory=dict)
    instructions: str = ""
    #: ``{rootCauseVerdict: record}``: the typed model's pre-filled verdict for
    #: the agent to confirm (#3813). Never written into the agent's overlay.
    jev: dict = field(default_factory=dict)


@dataclass
class RootCauseVerdictTasks(_Artefact):
    tasks: list[RootCauseVerdictTask] = field(default_factory=list)
    taskCount: int = 0
    schemaHint: dict = field(default_factory=dict)
    notes: str = ""


@dataclass
class RootCauseVerdictApplyResult(_Artefact):
    verdicts: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    appliedCount: int = 0
    notes: str = ""


# ── Refutation pass — self-refute "safe/benign" conclusions (posture B) ──────
#
# The pipeline commits deeply to a flagship and can argue a real exploit down to
# "griefing"/"benign"/"documented-design", or discard a candidate as
# not-exploitable, or claim "verified-safe" from a vacuous 0-violation fuzz run —
# each a *safe conclusion* that nothing tried to break (#1976). This pass emits
# one refutation task per such conclusion for a connected agent to falsify, and
# records the verdicts as durable evidence the auditor uses to re-open a wrongly
# dismissed finding. The framework never calls an LLM; the agent does the
# adversarial reasoning.


@dataclass
class RefutationTask(_Artefact):
    """One conclusion to try to falsify: what was concluded safe/benign and why."""

    conclusionId: str = ""
    kind: str = ""          # discarded | downgraded | benign-argument | vacuous-green
    claim: str = ""         # the safe/benign statement being challenged
    locus: str = ""         # file:line / function the claim is about
    targetFields: list[str] = field(default_factory=list)
    context: dict = field(default_factory=dict)
    instructions: str = ""
    #: Typed-model pre-scores (6.11, #3854): why the task exists when the
    #: model chose it (``candidate``, beside the marker that would have), the
    #: ``refuted`` Noul and the ``proposedSeverity`` Score. A pre-score only:
    #: ``rationale`` and ``attackPath`` stay the agent's, and a typed verdict
    #: with no rationale never closes anything. Absent when the model is off.
    jev: dict = field(default_factory=dict)


@dataclass
class RefutationTasks(_Artefact):
    tasks: list[RefutationTask] = field(default_factory=list)
    taskCount: int = 0
    schemaHint: dict = field(default_factory=dict)
    notes: str = ""


@dataclass
class RefutationApplyResult(_Artefact):
    verdicts: list = field(default_factory=list)   # every recorded refutation verdict
    refuted: list = field(default_factory=list)    # ids the agent falsified (re-open)
    skipped: list = field(default_factory=list)
    appliedCount: int = 0
    notes: str = ""
    #: ``reopenSignals``: typed pre-scored verdicts that arrived with no
    #: ``rationale``, so they were not applied and are surfaced as re-open
    #: signals for the auditor instead (6.11, #3854). Absent when none arrived.
    jev: dict = field(default_factory=dict)


# ── Phase 7A — Automated Severity Prep ───────────────────────────────────


@dataclass
class TriagePreFill:
    permissionless: bool = False
    realistic: bool = False
    protocolWide: bool = False
    permanent: bool = False
    directTheft: bool = False
    violatesAssumptions: bool = False
    chainable: bool = False


@dataclass
class ConfidenceScore:
    hasPoc: bool = False
    rootCauseVerified: bool = False
    impactQuantified: bool = False
    autoConfidence: str = ""


@dataclass
class CalibratedConfidence:
    """Per-finding confidence that propagates and compounds across phases (#1301).

    Computed by :mod:`audit_core.confidence` from three independent evidence
    phases — detection (how many / what kind of detectors), validation (did p5
    reproduce it — real test-results, not ``bool(poc)``), and economic
    feasibility (profitable per p6) — composed into a calibrated ``[0, 1]``
    ``value`` with a high | medium | low ``band``. ``detection`` / ``validation``
    / ``economic`` expose the component breakdown; ``overridden`` marks an
    auditor override; ``flaggedForReview`` marks a low-confidence finding the
    report should route to review rather than ship. All fields trailing-optional.
    """

    value: float = 0.0
    band: str = ""              # high | medium | low
    detection: float = 0.0
    validation: float = 0.0
    economic: float = 0.0
    overridden: bool = False
    flaggedForReview: bool = False
    rationale: list[str] = field(default_factory=list)


@dataclass
class PlatformRubric:
    platform: str = ""
    suggestedSeverity: str = ""
    rubricNotes: str = ""
    appliedRules: list[str] = field(default_factory=list)


@dataclass
class DuplicateLikelihood:
    score: float = 0.0
    band: str = ""  # high | medium | low | none
    closestMatch: str = ""
    matchSource: str = ""  # findings-corpus | in-scope-finding | prior-engagement
    # Cross-engagement known-issue annotation (#1295). Populated when the finding
    # resembles a shipped corpus pattern (``knownPattern``) or recurs from a
    # prior engagement (``priorEngagementRef``); ``suggestedRemediation`` carries
    # the fix reference the match already knows.
    knownPattern: str = ""
    priorEngagementRef: str = ""
    suggestedRemediation: str = ""


@dataclass
class SeverityPrepFinding:
    findingId: str = ""
    title: str = ""
    impactCategory: str = ""
    #: The severity the finding ARRIVED with, from p6. 7A used to re-derive
    #: severity from `classification` alone and never read this field, so a
    #: hand-corrected upstream grade was discarded and 30 of 101 findings
    #: reached 7B blank -- where `suggest_severity` defaults a blank to Medium,
    #: promoting three the p6 lead had graded Informational. Carried through so
    #: 7B and 7C can see what they are overriding. (#3442)
    upstreamSeverity: str = ""
    typicalSeverity: str = ""
    # The impact floor the threat model implies for this finding — the severity it
    # is worth *at least* because it crosses an unenforced value-at-risk boundary /
    # violates a fund-loss assumption, regardless of whether a PoC was authored.
    # Calibration raises `typicalSeverity` to it and the platform rubric will not
    # cap below it for lack of a PoC. "" = no floor. (#1964)
    impactFloor: str = ""
    accessLevel: str = ""
    scope: str = ""
    triagePreFill: TriagePreFill = field(default_factory=TriagePreFill)
    confidenceScore: ConfidenceScore = field(default_factory=ConfidenceScore)
    platformRubric: PlatformRubric = field(default_factory=PlatformRubric)
    duplicateLikelihood: DuplicateLikelihood = field(
        default_factory=DuplicateLikelihood,
    )
    # Calibrated confidence that compounds detection × validation × economics
    # (#1301). Trailing-optional; attached by 7A.3 once the phase signals are
    # available, and ranked / review-flagged by the report.
    confidence: CalibratedConfidence = field(default_factory=CalibratedConfidence)
    #: Typed-model answers beside the values they fed, with the heuristic
    #: value each one sits beside. Empty, and dropped by ``to_dict``, when
    #: the model is off. (#3719)
    jev: dict = field(default_factory=dict)


@dataclass
class SeverityPrep(_Artefact):
    findings: list[SeverityPrepFinding] = field(default_factory=list)
    #: Records `is_gradeable` refused, complete and machine-readable. The
    #: refusal used to exist only as English inside `coverageLimitations`, with
    #: the id list truncated at 8 — so 17 of 25 ids were unrecoverable from the
    #: artefact by any reader, and `severity_triage` could not honour the
    #: decision even in principle. It re-admitted all 25 and graded them Medium,
    #: which is the 22% inflation #3448 exists to stop, one phase downstream.
    #: `{"id": ..., "reason": ...}`. (#3609)
    notGraded: list[dict] = field(default_factory=list)
    #: What the grading below could not take account of: an unknown platform
    #: (so no rubric ran), or a classification outside the impact table. Both
    #: used to be INFO log lines, and a run that graded 101 findings against no
    #: rubric said so nowhere a reader would look. (#3441, #3442)
    coverageLimitations: list[str] = field(default_factory=list)


# ── Phase 7B — Semi-Automated Calibration ────────────────────────────────


@dataclass
class ChainDetection:
    isChained: bool = False
    chainedWith: list[str] = field(default_factory=list)
    chainedSeverity: str = ""
    chainRationale: str = ""


@dataclass
class ConditionAnnotation:
    hasConditions: bool = False
    conditions: list[str] = field(default_factory=list)
    conditionRealism: str = ""


@dataclass
class DesignVsImpl:
    isDesignIssue: bool = False
    documentedBehavior: bool = False
    usersWarned: bool = False


@dataclass
class ImmunefiPayoutBand:
    """Immunefi TVL-scaled payout estimate for a finding (doc 7.3.1).

    Immunefi is impact-first for *severity*; the *payout* scales with the funds
    placed at risk, floored/capped by the program's TVL tier. Empty (all-zero /
    ``known=False``) when the funds-at-risk magnitude could not be determined —
    the band is only asserted when a real magnitude is known.
    """

    known: bool = False
    severity: str = ""                # impact-first severity the band grades off
    fundsAtRiskUsd: str = ""          # magnitude the payout scaled against
    tvlTier: str = ""                 # which TVL tier selected the floor/cap
    estimateUsd: str = ""             # point payout estimate
    payoutFloorUsd: str = ""          # tier/severity floor
    payoutCapUsd: str = ""            # tier/severity cap
    basis: str = ""                   # human-readable rule string


@dataclass
class SeverityCalibrationFinding:
    findingId: str = ""
    title: str = ""
    severitySuggestion: str = ""
    #: The grade the finding arrived with, so 7C and the auditor can see what
    #: the suggestion is overriding. 7B read the platform rubric and the typical
    #: severity and nothing else, so it had no opinion about the previous
    #: phase's grade: it agreed with p6 on 15 of 101 findings, emptied the
    #: Informational tier, and promoted a record titled "REFUTED reentry path"
    #: to Critical. (#3443)
    upstreamSeverity: str = ""
    #: Signed tier delta from `upstreamSeverity` to `severitySuggestion`, so the
    #: records that MOVED can be reviewed instead of the whole corpus. 0 when
    #: they agree or when there is nothing to compare against.
    severityDelta: int = 0
    chainDetection: ChainDetection = field(default_factory=ChainDetection)
    conditionAnnotation: ConditionAnnotation = field(default_factory=ConditionAnnotation)
    designVsImpl: DesignVsImpl = field(default_factory=DesignVsImpl)
    calibrationWarnings: list[str] = field(default_factory=list)
    # NOTE: ``llmSeverity`` / ``severityReasoning`` used to live here as the
    # hand-off from a posture-A LLM drafting path the framework no longer has.
    # No producer ever wrote them, so every consumer read a permanent null and
    # the severity-decision agent was instructed to reconcile against nothing.
    # Removed rather than given a producer. (#2223)
    # Immunefi TVL→payout band (doc 7.3.1), populated only for immunefi scopes
    # when a funds-at-risk magnitude is known; empty otherwise. (#1189)
    immunefiPayout: ImmunefiPayoutBand = field(default_factory=ImmunefiPayoutBand)
    #: Typed-model answers beside the values they fed, with the heuristic
    #: value each one sits beside. Empty, and dropped by ``to_dict``, when
    #: the model is off. (#3719)
    jev: dict = field(default_factory=dict)


@dataclass
class SeverityCalibration(_Artefact):
    findings: list[SeverityCalibrationFinding] = field(default_factory=list)


# ── Phase 7C — Manual Severity Judgment ──────────────────────────────────


@dataclass
class TriagedPoCInfo:
    file: str = ""
    command: str = ""
    expectedOutput: str = ""


@dataclass
class TriagedEconomics:
    profitable: bool = False
    capitalRequired: str = ""
    repeatable: bool = False
    scalesWithTVL: bool = False
    #: Whether the three booleans above were MEASURED, carried through from
    #: `FindingEconomics`. #3439 added it and #3492 added `outcome` so an
    #: unresolved profitability screen could not read as a measured "not
    #: profitable" -- and neither survived the p6 -> p7C copy, because this
    #: dataclass had nowhere to put them. `triaged-findings.json` is what p8,
    #: p9, p10 and `sarif` consume, so the bare `profitable: false` those two
    #: issues removed was being re-created one artifact downstream, on the
    #: flagship PoC-verified drain among others.
    #:
    #: `confidence._economic_score` has a fallback for artifacts lacking this
    #: field which reads `capitalRequired` / `notes` as evidence of assessment
    #: -- and both are non-empty here, so the fallback returned "assessed, not
    #: profitable". That is #3492 exactly: the sentence disclaiming the verdict
    #: was the thing that made it count as one. (#3667)
    determined: bool = False
    #: What the screen concluded, when it concluded anything. A zero-profit
    #: FREEZE is not the same finding as an unprofitable theft.
    outcome: str = ""
    notes: str = ""


@dataclass
class TriagedFinding:
    id: str = ""
    title: str = ""
    severity: str = ""
    # The heuristic grade 7C derived from the 7A/7B signals (calibration
    # suggestion → rubric → typical). It seeds ``severity`` only when the finding
    # carries no auditor prior; when a p4 ``add_finding`` severity exists that
    # prior wins and the heuristic is preserved here as a transparent suggestion
    # instead of silently overwriting the auditor's grade. (#1960)
    suggestedSeverity: str = ""
    confidence: str = ""
    impactCategory: str = ""
    access: str = ""
    privilegedRole: str = ""
    conditions: str = ""
    scope: str = ""
    duration: str = ""
    recoveryPath: str = ""
    assumptions: list[str] = field(default_factory=list)
    chainedWith: list[str] = field(default_factory=list)
    timingConstraint: str = ""
    designVsImpl: str = ""
    platformNotes: str = ""
    rootCause: str = ""
    impact: str = ""
    poc: TriagedPoCInfo = field(default_factory=TriagedPoCInfo)
    economics: TriagedEconomics = field(default_factory=TriagedEconomics)
    sourcePhase: str = ""
    # The *original* upstream source id — the p4 finding id (F-001) that the p6
    # candidate was raised from, copied verbatim from the p6 record's own
    # back-ref. It is deliberately NOT the p6 candidate id: ``id`` already
    # carries the CAND-### chain forward, so joins against
    # validated-findings.json must use ``id``, not ``sourceId``. (#2218)
    sourceId: str = ""
    #: What this record actually IS. Everything reaching p7 is re-keyed into the
    #: positional ``CAND-NNN`` namespace, which erases the distinction between a
    #: defect and the bookkeeping that travelled with it: one run produced 148
    #: records of which only 105 were findings — 17 were p5 property-violation
    #: rows and 26 were p6 scaffold artefacts keyed to a *file path* rather than
    #: to a bug. Counted naively that publishes ~1.4x the real finding count, and
    #: renders test-harness paths as gradeable findings.
    #:
    #: Only ``finding`` may be counted, graded or reported. (#3348)
    #:
    #: ``property-held`` and ``duplicate`` were added by #3534. A p5 property
    #: that HELD is not a finding at all — all 44 ``DYN-*`` rows on one run came
    #: through as ``property-violation`` at a default Medium, including one that
    #: survived 16,384 calls with 0 reverts, so the better the dynamic suite the
    #: more noise it produced. ``duplicate`` marks a record another record
    #: already covers at the same locus with the same root cause; it is marked
    #: rather than dropped, because losing a real finding is not recoverable.
    recordKind: str = "finding"
    # finding | property-violation | property-held | scaffold-artifact | duplicate
    #: The record this one duplicates, when ``recordKind == "duplicate"``. (#3534)
    duplicateOf: str = ""
    #: Typed-model answers beside the values they fed, with the heuristic
    #: value each one sits beside. Empty, and dropped by ``to_dict``, when
    #: the model is off. (#3719)
    jev: dict = field(default_factory=dict)


@dataclass
class TriagedFindings(_Artefact):
    findings: list[TriagedFinding] = field(default_factory=list)
    #: Merge-time warnings on the artefact itself: orphan records that appear in
    #: no 7A/7B artefact, and the duplicate clusters that were collapsed. The
    #: orphan diagnosis existed only as a line in a downstream tool's output,
    #: which is easy to miss and easy to lose. (#3534)
    mergeWarnings: list[str] = field(default_factory=list)

    @property
    def realFindings(self) -> list[TriagedFinding]:
        """The subset that is actually a defect — the only countable set."""
        return [f for f in self.findings if f.recordKind == "finding"]


# ── Phase 8A — Automated Report Prep ─────────────────────────────────────


@dataclass
class ReportMeta:
    commitHash: str = ""
    platform: str = ""
    scope: str = ""
    auditor: str = ""
    date: str = ""
    toolsUsed: list[str] = field(default_factory=list)
    methodology: str = ""
    # Coverage & limitations notes surfaced into the report when a consumed
    # upstream artefact was degraded (a tool was skipped/absent, so an empty
    # result is "unknown", not "clean"). Each entry names the runner(s) that did
    # not execute. Empty by default = no degradation to report. (#1279)
    coverageLimitations: list[str] = field(default_factory=list)


@dataclass
class FindingIdMapping:
    findingId: str = ""
    assignedId: str = ""
    severity: str = ""
    title: str = ""


@dataclass
class PreFilledFinding:
    assignedId: str = ""
    title: str = ""
    severity: str = ""
    confidence: str = ""
    description: str = ""
    affectedCode: str = ""
    rootCause: str = ""
    attackScenario: str = ""
    impact: str = ""
    poc: str = ""
    recommendation: str = ""
    # Upstream identity carried from the triaged finding so 8B/8C consumers
    # join on a stable id instead of re-deriving the assignedId (H-01) →
    # findingId (CAND-001) map via report-prep.findingIds — the ad-hoc
    # re-derivation that 8B.5 forgot (root cause of #1201). (#1281)
    findingId: str = ""
    sourceId: str = ""
    # Vulnerability class carried from the triaged finding so 8C can derive
    # CWE/SWC tags (8A.6) without re-inferring from prose. Empty when the
    # upstream finding declared no classification. (#1208)
    classification: str = ""
    # Source finding ids folded into this record by the cross-tier code-locus
    # dedup/merge pass (#1305). Empty for a single-source finding; when two+
    # tiers (static/manual/dynamic) reported the same locus+class it lists every
    # merged source id so the report shows one finding carrying the union of the
    # evidence. Trailing-optional — a lone finding is unchanged.
    mergedFrom: list[str] = field(default_factory=list)
    #: Prose fields 8A copied verbatim from an upstream artefact rather than
    #: anyone authoring them here. Inherited text is not the auditor's Phase-8
    #: prose, and ``apply_report_writeups`` only ever filled a *blank* field —
    #: so ``description``, which 8A always seeds from the p4 finding, was
    #: unreachable by the authoring handshake on every p4-sourced finding. It
    #: was filled 0 times across 57 findings while the tool reported
    #: ``skipped: 0``, and it ended up carrying 105 of the report's 200 em
    #: dashes: the one field the ste-plain-writing pass could not touch.
    #: Same contract as ``Report.generatedSummaryFields`` — machine-seeded, so
    #: an authored draft may replace it; genuine auditor prose still may
    #: not. (#3623, #2199)
    seededFields: list[str] = field(default_factory=list)
    #: The PRIMARY finding this one duplicates, on a record p7 RETAINED. p7 has
    #: written `duplicateOf` since #3534 and no p8 module read it, so the only
    #: handshake-reachable way to say "same bug as F-012" was the `duplicate`
    #: verdict -- which closes the record and drops its evidence from the
    #: report. A closed duplicate never reaches here (`partition_reportable`
    #: excludes it); this field carries the retained kind. (#3672)
    duplicateOf: str = ""
    #: The role an attacker must already hold, in the controlled vocabulary
    #: `_required_privilege` reads ("none, permissionless", "owner / admin",
    #: "conditional: …"). #3539 added that escape hatch and it had a reader and
    #: no writer: no `PreFilledFinding` member, and not in `_AUTHORABLE_FIELDS`,
    #: so no route existed from p7 OR from a lead. The heuristic was therefore
    #: always in charge, and it fires on "admin" appearing anywhere in the
    #: write-up -- which is guaranteed in any finding explaining what the
    #: attacker does NOT need. Three permissionless findings shipped stamped
    #: "An attacker must already hold owner / admin", the single most common
    #: reason a submission is invalidated as trusted-admin, in the artefact
    #: whose whole purpose is submission. (#3671, #3539)
    requiredPrivilege: str = ""
    #: p7's resolved access level, so `_recorded_access` has something to read.
    #: It outranks the prose scan and reached `report.json` on 0 of 29
    #: findings, because 8A had nowhere to put it. (#3671)
    access: str = ""
    #: Whether p6 recorded a PASSING PoC. `_poc_proves_permissionless` is
    #: #3539's dispositive route and it needs `poc.verified`, which
    #: `_poc_to_text` flattens away: all 29 findings reached `report.json` with
    #: `poc` a string, so the route was unreachable on the artefact it was
    #: built to read. (#3671)
    pocVerified: bool = False


@dataclass
class MergeGroup:
    """One cross-tier dedup group: what survived, and what it absorbed. (#3451)"""

    survivorId: str = ""
    mergedFrom: list[str] = field(default_factory=list)
    severities: list[str] = field(default_factory=list)


@dataclass
class GasOptimization:
    """One gas-optimization instance. Its own deliverable, not a finding. (#3674)

    Code4rena and CodeHawks grade High / Medium / QA / **Gas**, and Gas is a
    separately-awarded pot — $1,500 of the prize on the engagement this was
    found on — judged on its own submission in its own format: a table of
    instances with estimated savings, not an impact / PoC / remediation
    write-up. audit-core could already mint a ``G-01`` id and had nowhere to
    put the result, so the gas report was hand-built outside the pipeline.

    Folding gas rows into ``findings`` is wrong for the OTHER deliverable too:
    a security report whose findings table carries 40 gas nits is harder to
    read, and the severity summary counted them into the same total.
    """

    id: str = ""
    title: str = ""
    file: str = ""
    line: int = 0
    #: The optimizable shape, e.g. ``storage-read-in-loop``.
    pattern: str = ""
    #: Gas saved per occurrence, as the auditor measured or estimated it. A
    #: string, not a number: "~2,100 per iteration" is the honest form and an
    #: int would force a false precision.
    estimatedSaving: str = ""
    suggestedChange: str = ""
    #: The upstream record this came from, so the gas submission and the
    #: security report can be reconciled.
    sourceId: str = ""


@dataclass
class ExcludedRecord:
    """A p7 record 8A kept out of the numbered finding set, and why. (#3613)"""

    findingId: str = ""
    title: str = ""
    #: ``recordKind`` (``duplicate`` / ``property-held`` / ``scaffold-artifact``
    #: / ``lead`` / …) or ``verdict`` when the closure arrived as the record's
    #: severity label instead.
    reason: str = ""
    #: The exact ``recordKind`` or severity label that closed it, verbatim, so
    #: the exclusion can be argued with rather than only counted.
    label: str = ""


@dataclass
class ReportPrep(_Artefact):
    meta: ReportMeta = field(default_factory=ReportMeta)
    findingIds: list[FindingIdMapping] = field(default_factory=list)
    preFilled: list[PreFilledFinding] = field(default_factory=list)
    platformTemplate: str = ""
    submissionPreSort: list[str] = field(default_factory=list)
    #: The p0 engagement gates, carried into the report rather than left in p0:
    #: which scope this was produced against, whether it was signed, the intake
    #: and RoE verdicts, and any finding falling outside the signed scope. The
    #: verdict travels with the report; it never vetoes it. (#3322)
    engagement: dict = field(default_factory=dict)
    #: How many findings the cross-tier dedup was handed, and every group it
    #: collapsed. The drop was reported only in a log line -- invisible in terse
    #: MCP mode -- and on one run 46 hand-curated findings became 19, hiding two
    #: Criticals and six Highs inside other findings' `mergedFrom`. A merge that
    #: changes the client-facing finding count belongs in the artefact. (#3451)
    findingsBeforeMerge: int = 0
    mergeGroups: list[MergeGroup] = field(default_factory=list)
    #: Every p7 record that did NOT enter the numbered finding set, with the
    #: reason. p7 closes records on purpose — ``recordKind`` marks the
    #: duplicates, held properties, scaffold artefacts and ungradeable leads,
    #: and a ``duplicate`` / ``not-a-finding`` / ``invalid`` verdict closes the
    #: rest — but 8A read the raw ``findings`` list and had no status filter, so
    #: all of them fell through ``assign_finding_ids``' unknown-severity
    #: fallback into ``Informational`` and were handed real ``I-NN`` report ids.
    #: One run turned 131 records into 131 numbered findings where 57 were real:
    #: the pipeline's own dedup and refutation work, returned to the client as
    #: numbered informationals. They are excluded, and the exclusion is recorded
    #: here rather than being a silent drop. (#3613, and #2198 for the p6 half)
    excludedRecords: list[ExcludedRecord] = field(default_factory=list)
    #: Typed-decision answers behind the 8A.5 presort: per finding id, the
    #: QA-class Noul, the duplicate-of Choice and the within-tier Score, each
    #: beside the regex / similarity / title verdict it sits next to. Presort
    #: signals only. Absent without ``TYPESAFE_API_KEY``. (#3820)
    jev: dict = field(default_factory=dict)


# ── Phase 8B — Semi-Automated Report Validation ─────────────────────────


@dataclass
class HardeningFlag:
    assignedId: str = ""
    flag: str = ""
    category: str = ""
    suggestion: str = ""
    #: Typed-decision answer behind this flag, beside the rule's verdict
    #: (``heuristicValue``). Absent without ``TYPESAFE_API_KEY``. (#3825)
    jev: dict = field(default_factory=dict)


@dataclass
class CompletenessCheck:
    assignedId: str = ""
    missingFields: list[str] = field(default_factory=list)
    complete: bool = False


@dataclass
class PackagingWarning:
    assignedId: str = ""
    mistake: str = ""
    details: str = ""
    #: Typed-decision answer behind this flag, beside the rule's verdict
    #: (``heuristicValue``). Absent without ``TYPESAFE_API_KEY``. (#3825)
    jev: dict = field(default_factory=dict)


@dataclass
class PlatformComplianceCheck:
    assignedId: str = ""
    compliant: bool = False
    issues: list[str] = field(default_factory=list)


@dataclass
class DisputePrep:
    assignedId: str = ""
    likelyCounterarguments: list[str] = field(default_factory=list)
    rebuttalTemplates: list[str] = field(default_factory=list)
    #: Typed-decision answers per dispute category ("could a judge reasonably
    #: dispute this as <category>?"), each beside the whole-word trigger verdict
    #: (``heuristicValue``). Absent without ``TYPESAFE_API_KEY``. (#3830)
    jev: dict = field(default_factory=dict)


@dataclass
class SectionStyle:
    """One ``## `` section of ``report.md``, measured against the whole. (#3623)"""

    section: str = ""
    words: int = 0
    emDashes: int = 0
    #: Em dashes per 1000 words, rounded to two places.
    density: float = 0.0
    #: Set when this section's density diverges sharply from the document's own
    #: mean — the shape of a prose pass that skipped one section. Empty when the
    #: section is in line with the rest, which is the answer, not silence.
    outlierNote: str = ""


@dataclass
class ReportValidation(_Artefact):
    hardeningFlags: list[HardeningFlag] = field(default_factory=list)
    completenessChecks: list[CompletenessCheck] = field(default_factory=list)
    packagingWarnings: list[PackagingWarning] = field(default_factory=list)
    platformCompliance: list[PlatformComplianceCheck] = field(default_factory=list)
    disputePrep: list[DisputePrep] = field(default_factory=list)
    #: Per-section prose-coverage measurement of ``report.md``. The Phase-8
    #: ste-plain-writing pass was ATTESTED and never measured: on one run the
    #: lead reported it applied and the section holding 83% of the report by
    #: word count went through untouched, carrying all 200 of the document's em
    #: dashes while every other section held zero. None of 8B's five check
    #: families looks at prose at all, and 8B never opened ``report.md``.
    #:
    #: A coverage signal, deliberately NOT a score: the skill's own measurement
    #: on this repo found the draft that scored better read worse, so a
    #: threshold would make the report worse and still not detect a skipped
    #: section. This compares the document against itself. (#3623)
    styleCoverage: list[SectionStyle] = field(default_factory=list)
    #: Every typed answer to an 8B.1 / 8B.3 prose check, per report id, beside
    #: the rule's verdict, including the answers that cleared a rule's flag and
    #: so have no flag to ride on. Absent without ``TYPESAFE_API_KEY``. (#3825)
    jev: dict = field(default_factory=dict)


# ── Phase 8C — Manual Report Writing ────────────────────────────────────


@dataclass
class ReportFinding:
    id: str = ""
    title: str = ""
    severity: str = ""
    confidence: str = ""
    affectedCode: str = ""
    rootCause: str = ""
    attackScenario: str = ""
    impact: str = ""
    # 1-2 paragraph narrative of the vulnerability. Produced by 8A prep and by
    # the 8C posture-B writeup assist; carried through by polish_findings. (#1664)
    description: str = ""
    poc: str = ""
    recommendation: str = ""
    platformNotes: str = ""
    #: The platform's unmet submission requirements, re-derived every run from
    #: the *merged* report by ``apply_platform_compliance``. Machine-owned and
    #: deliberately separate from ``platformNotes``: while the two shared one
    #: field, an auditor clearing a stale note left "", which is blank, so the
    #: rebuild's note won on the next run — clearing it was the one edit the
    #: prose merge could not preserve. Empty means the merged finding meets the
    #: platform's requirements, not that nothing was checked. (#3616)
    complianceNotes: list[str] = field(default_factory=list)
    disputeStatus: str = "none"
    disputeNotes: str = ""
    # Upstream identity carried from PreFilledFinding so 8C.6 traceability
    # joins on a stable id rather than re-deriving via report-prep.findingIds.
    # `id` is the report id (H-01); `findingId` is the upstream candidate id
    # (CAND-001); `sourceId` is the original source id (F-001). (#1281)
    findingId: str = ""
    sourceId: str = ""
    # 8A.6 — CWE/SWC taxonomy tags derived from the finding's vulnerability
    # class, and a per-finding disposition status (open/confirmed/acknowledged;
    # default "open"). Empty CWE/SWC when the class is unknown. These make the
    # documented 8A.6 tagging structurally present so a future SARIF exporter
    # (8A.7, #1293) has data to serialise. (#1208)
    cwe: str = ""
    swc: str = ""
    status: str = "open"
    #: Carried from ``PreFilledFinding.seededFields`` — the prose fields 8A
    #: copied from upstream rather than anyone authoring here, which the
    #: posture-B writeup pass is therefore allowed to replace. (#3623)
    seededFields: list[str] = field(default_factory=list)
    # Source finding ids folded into this record by the 8A cross-tier
    # code-locus dedup/merge pass, carried through 8C so a consumer reading
    # only report.json can see the finding was independently corroborated by
    # the static/manual/dynamic tiers — the signal that justifies the merge.
    # Empty for a single-source finding; trailing-optional. (#1305, #2197)
    mergedFrom: list[str] = field(default_factory=list)
    #: A RETAINED duplicate's primary, carried from p7's `duplicateOf`. Distinct
    #: from ``mergedFrom``, which records records that were COLLAPSED into this
    #: one: here both findings stay in the table, grouped. p7 has written the
    #: field since #3534 and nothing here read it, so p8 re-derived its own
    #: grouping and could disagree with p7's severity table. (#3672)
    duplicateOf: str = ""
    #: The role an attacker must already hold. #3539's escape hatch, given the
    #: writer it never had: `immunefi_reports._required_privilege` returns it
    #: verbatim in preference to its keyword heuristic. (#3671)
    requiredPrivilege: str = ""
    #: p7's resolved access level, read by `_recorded_access`. (#3671)
    access: str = ""
    #: Whether p6's PoC ran green, preserved as a flag beside the flattened
    #: `poc` text so #3539's dispositive permissionless route survives the
    #: p6 -> p8 copy. (#3671)
    pocVerified: bool = False
    #: Typed-decision answer behind the fallback ``cwe`` / ``swc`` class, beside
    #: the keyword hit (``heuristicValue``). Only a finding with no resolvable
    #: explicit class is ever asked. Absent without ``TYPESAFE_API_KEY``. (#3842)
    jev: dict = field(default_factory=dict)


@dataclass
class TraceLink:
    findingId: str = ""          # report / assigned id
    title: str = ""
    sourcePhase: str = ""        # upstream phase the finding originated in
    sourceId: str = ""           # id in the upstream artifact
    pocFile: str = ""            # PoC that proved it (from validated-findings)
    pocCommand: str = ""
    #: Why the PoC column reads the way it does. A blank cell is ambiguous
    #: between "this finding needs no PoC" and "the PoC was suppressed because
    #: it is an unimplemented scaffold" — and the table is the report's coverage
    #: statement, so the difference is the whole point of the row. Set to
    #: ``present``, ``none (unimplemented scaffold)`` or ``none``. (#3614)
    pocStatus: str = ""
    invariantViolated: str = ""
    # join key into p10 monitoring.invariantCoverage → the watching monitor
    monitorRef: str = ""


@dataclass
class Report(_Artefact):
    meta: ReportMeta = field(default_factory=ReportMeta)
    executiveSummary: str = ""
    systemOverview: str = ""
    #: Summary fields whose current value is the TEMPLATE's, not a human's.
    #: `report_write` always composes a summary, and `apply_report_writeups`
    #: only fills blanks so as never to overwrite the auditor -- but the value it
    #: was protecting was written moments earlier by the same phase, so the
    #: agent-drafted executive summary and system overview, the two
    #: highest-value pieces of prose in the deliverable, could never land on a
    #: first run. Apply overwrites what is listed here and still refuses to
    #: overwrite human prose. Cleared for each field it replaces. (#3453)
    generatedSummaryFields: list[str] = field(default_factory=list)
    findings: list[ReportFinding] = field(default_factory=list)
    informationals: list[str] = field(default_factory=list)
    #: The gas deliverable — a separately-awarded, separately-judged submission
    #: on Code4rena and CodeHawks, kept OUT of `findings` and out of the
    #: severity summary's total. `Gas`-tier records are routed here by
    #: `partition_reportable`. (#3674)
    gasOptimizations: list[GasOptimization] = field(default_factory=list)
    #: Every `informationals` entry the 8C rebuild has ever offered this
    #: report. `merge_report` unioned the rebuild into the auditor's list, so
    #: an entry they DELETED was absent from the existing list, present in the
    #: rebuild, and came back on every re-run; an entry they EDITED came back
    #: beside its own edit, because the entry key falls back to the text. This
    #: is the ledger that tells "the auditor removed this" apart from "p6
    #: discarded something new". Bookkeeping, not report content: no renderer
    #: emits it. (#3673)
    informationalsOffered: list[str] = field(default_factory=list)
    submissionOrder: list[str] = field(default_factory=list)
    platformFormat: str = ""
    # 8C.6 — finding→PoC→invariant(→monitor) traceability
    traceability: list[TraceLink] = field(default_factory=list)
    # 8C.7 — p6.7 multi-step exploit chains folded in from exploit-chains.json
    # (raw ExploitChain dicts); empty when p6.7 produced no chains. (#1278)
    chainedExploits: list[dict] = field(default_factory=list)
    # 8C.8 — p1's weird-ERC20 / token-compatibility analysis folded in from
    # value-flow.json (compatibility matrix, approval/Permit2 exposure, signature
    # semantics, return-value sites); empty when p1 found no such risks. (#1297)
    tokenCompatibility: dict = field(default_factory=dict)
    # 8C.10 — the p2 minimal mitigation cut-set folded in from
    # mitigation-cutset.json: "these N guards break M of the enumerated attack
    # paths". Empty when p2.12 produced no cut set, so the section renders only on
    # real signal, exactly like the two folds above it. (#3376)
    mitigationCutSet: dict = field(default_factory=dict)
    # 8C.10 — the assume-guarantee residue (#3364/#3366). An external callee's
    # guarantee is undischargeable by definition, and a counterparty chain's
    # emitting handler is outside the audit, so those assumptions can only ever
    # be *reported*. Dropping them silently is what turns "this holds if the
    # integrated protocol behaves" into an unqualified clean bill of health.
    residualTrustAssumptions: list[dict] = field(default_factory=list)
    # 8C.9 — degradation provenance for the report artefact: what actually ran
    # across the pipeline. Feeds the auto "Coverage & Limitations" section so an
    # empty/partial run reads as "unknown", not "clean". Default = full run. (#1290)
    provenance: RunProvenance = field(default_factory=RunProvenance)
    #: Typed-decision answers behind the executive summary's risk-theme order:
    #: one Score per theme, beside the alphabetical order it replaced. The
    #: summary prose stays the agent's. Absent without ``TYPESAFE_API_KEY``.
    #: (#3851)
    jev: dict = field(default_factory=dict)


# ── Phase 4A — Automated Review Prep ─────────────────────────────────────


@dataclass
class TransferSite:
    file: str = ""
    line: int = 0
    function: str = ""
    transferType: str = ""
    snippet: str = ""


@dataclass
class AuthEntry:
    file: str = ""
    function: str = ""
    modifiers: list[str] = field(default_factory=list)
    stateVarsWritten: list[str] = field(default_factory=list)
    #: ``guardKind`` (a Choice over none / owner-role / pause-only /
    #: initializer / per-record) and ``reachable`` (row 1.8's shared Noul),
    #: beside the signature-tail reading. Absent when the model is off. (#3861)
    jev: dict = field(default_factory=dict)


@dataclass
class CveFinding:
    package: str = ""
    version: str = ""
    cve: str = ""
    severity: str = ""
    description: str = ""
    source: str = ""


@dataclass
class UpgradeCheck:
    tool: str = ""
    passed: bool = False
    findings: list[str] = field(default_factory=list)
    # Why the validator did not run (binary absent, precondition unmet). A
    # check that never executed is NOT a pass: `passed=False` with a
    # skippedReason is "unknown", and the renderer shows "skipped" rather than
    # a pass/fail cell, so an unvalidated upgradeable target cannot render as
    # two green rows. "" = the check actually ran. (#2354)
    skippedReason: str = ""


@dataclass
class GasPattern:
    file: str = ""
    line: int = 0
    pattern: str = ""
    snippet: str = ""


@dataclass
class LaneDecisionEntry:
    """One selected p4 review lane, with the signals that selected it."""

    lane: str = ""
    #: Why-provenance: the leaf ``signal(...)`` facts the routing rules used.
    because: list[str] = field(default_factory=list)


@dataclass
class LaneRouting:
    """The p2→p4 review-lane routing recorded in ``review-prep.json``.

    The Datalog router (``audit_core.review_routing``) was dead code — no CLI,
    MCP tool or phase module called it, so no audit ever recorded a lane
    decision, the rules were never evaluated on real pipeline data, and the
    Phase-4 fan-out stayed procedural prose in the agent file. Recording the
    decisions here is what makes lane selection auditable.

    Empty ≠ clean applies to lane selection too: an empty ``lanes`` list with a
    non-empty ``skippedReason`` means routing did not run, which is not the same
    as "no review lane applies to this target". (#2415)
    """

    signals: list[str] = field(default_factory=list)
    lanes: list[LaneDecisionEntry] = field(default_factory=list)
    skippedReason: str = ""
    #: One Noul per lane over the fingerprint (``lanes``), and the substring
    #: signals as ``heuristicValue``. A confident yes adds a ``model:<lane>``
    #: signal; nothing removes one. Absent when the model is off. (#3856)
    jev: dict = field(default_factory=dict)


@dataclass
class ReviewPrep(_Artefact):
    transferSites: list[TransferSite] = field(default_factory=list)
    authSurface: list[AuthEntry] = field(default_factory=list)
    cveScan: list[CveFinding] = field(default_factory=list)
    upgradeChecks: list[UpgradeCheck] = field(default_factory=list)
    gasPatterns: list[GasPattern] = field(default_factory=list)
    synthesisLeads: list[dict] = field(default_factory=list)
    laneRouting: LaneRouting = field(default_factory=lambda: LaneRouting())
    #: Why the work queue below is not this target's. The p4C finding-proposals
    #: path takes its ENTIRE queue from `synthesisLeads`; with that field empty
    #: the queue silently became the generic 12-objective checklist, containing
    #: nothing about this target, and `synthesisLeads: 0` was the only trace —
    #: which reads as "p3 found no leads worth carrying forward". On the target
    #: that surfaced this, p3 had produced 25 triaged true positives including
    #: the audit's Critical, and none of them reached the proposals path.
    #: (#3524)
    coverageLimitation: str = ""
    notes: str = ""


# ── Phase 4B — Semi-Automated Review ─────────────────────────────────────


@dataclass
class AccountingVar:
    contract: str = ""
    name: str = ""
    varType: str = ""
    role: str = ""
    #: The role Choice that added a variable the name dictionary does not list,
    #: with the dictionary's ``""`` as ``heuristicValue``. Absent when the
    #: model is off. (#3882)
    jev: dict = field(default_factory=dict)


@dataclass
class AccountingEquation:
    contract: str = ""
    variables: list[AccountingVar] = field(default_factory=list)
    shareEquation: str = ""
    propertyStubs: list[str] = field(default_factory=list)
    suspiciousRounding: list[str] = field(default_factory=list)


@dataclass
class DiffTarget:
    reference: str = ""
    modifiedFiles: list[str] = field(default_factory=list)
    addedLines: int = 0
    removedLines: int = 0
    diffuscScaffold: str = ""


@dataclass
class MevSurface:
    function: str = ""
    file: str = ""
    line: int = 0
    missingProtection: str = ""
    isValueChanging: bool = False
    #: The missing-protection Choice beside the window verdict, and row 1.10's
    #: MEV-vector answers. Absent when the model is off. (#3880)
    jev: dict = field(default_factory=dict)


@dataclass
class CoverageGapAgg:
    untestedRiskClusters: list[str] = field(default_factory=list)
    untracedTransferSites: list[str] = field(default_factory=list)
    zeroCoverageFunctions: list[str] = field(default_factory=list)
    unresolvedSuspicious: list[str] = field(default_factory=list)
    unguardedStateWriters: list[str] = field(default_factory=list)
    synthesisBlindSpots: list[str] = field(default_factory=list)
    #: ``clusterCoverage``: per risk cluster the keywords called covered, the
    #: per-(cluster, finding) Nouls and the verdict they gave (#3877);
    #: ``openGuards``: guarded writers whose guard kind leaves the write open
    #: (#3861). Absent when the model is off.
    jev: dict = field(default_factory=dict)


@dataclass
class FuzzScaffold:
    contract: str = ""
    tool: str = ""
    scaffoldPath: str = ""
    invariantsCovered: list[str] = field(default_factory=list)


@dataclass
class AttackChecklistItem:
    contract: str = ""
    objective: int = 0
    objectiveLabel: str = ""
    relevant: bool = False
    notes: str = ""
    #: The objective Noul for this contract, beside the keyword-map verdict.
    #: Absent when the model is off. (#3873)
    jev: dict = field(default_factory=dict)


@dataclass
class OffChainActorEntry:
    role: str = ""
    file: str = ""
    line: int = 0
    pattern: str = ""
    trustAssumption: str = ""


@dataclass
class TokenFlowEdge:
    contract: str = ""
    function: str = ""
    transferType: str = ""  # "transfer" | "transferFrom" | "mint" | "burn" | "invoke"
    amountTracked: bool = False
    file: str = ""
    line: int = 0


@dataclass
class CrossContractAccountingFlow:
    chain: list[str] = field(default_factory=list)
    contracts: list[str] = field(default_factory=list)
    tokenTransfers: list[TokenFlowEdge] = field(default_factory=list)
    feePoints: list[str] = field(default_factory=list)
    roundingSites: list[str] = field(default_factory=list)
    conservationStatus: str = ""  # "verified" | "unverified" | "suspicious"
    risk: str = ""
    note: str = ""
    #: Pass-1 status Choice and risk Score beside the presence-test values;
    #: the Score orders the flows and never rewrites ``risk``. Absent when the
    #: model is off. (#3889)
    jev: dict = field(default_factory=dict)


@dataclass
class CrossContractInvariantLink:
    contractA: str = ""
    contractB: str = ""
    variableA: str = ""
    variableB: str = ""
    relationship: str = ""  # "must-equal" | "must-not-exceed" | "derived-from"
    verified: bool = False
    note: str = ""


@dataclass
class CallbackAccountingHazard:
    chain: list[str] = field(default_factory=list)
    callbackPoint: str = ""
    staleVariable: str = ""
    contract: str = ""
    risk: str = ""
    note: str = ""
    #: ``staleRead``: is the variable read in the callback window before its
    #: update. Absent when the model is off. (#3889)
    jev: dict = field(default_factory=dict)


@dataclass
class CrossContractAccountingReport(_Artefact):
    flows: list[CrossContractAccountingFlow] = field(default_factory=list)
    invariantLinks: list[CrossContractInvariantLink] = field(default_factory=list)
    callbackHazards: list[CallbackAccountingHazard] = field(default_factory=list)
    feePropagationRisks: list[str] = field(default_factory=list)
    roundingPropagationRisks: list[str] = field(default_factory=list)
    crossChainMessageRisks: list[str] = field(default_factory=list)
    totalFlowsAnalyzed: int = 0
    suspiciousFlows: int = 0
    notes: str = ""
    #: ``suppressedCallbackHazards``: the pass-5 hazards a confident "read only
    #: after the update" answer kept out of ``callbackHazards``, each with its
    #: decision id, so none is dropped silently. Absent when the model is off.
    #: (#3889)
    jev: dict = field(default_factory=dict)


@dataclass
class ReviewWorkspace(_Artefact):
    accountingEquations: list[AccountingEquation] = field(default_factory=list)
    diffTargets: list[DiffTarget] = field(default_factory=list)
    mevSurfaces: list[MevSurface] = field(default_factory=list)
    coverageGaps: CoverageGapAgg = field(default_factory=CoverageGapAgg)
    fuzzScaffolds: list[FuzzScaffold] = field(default_factory=list)
    attackChecklist: list[AttackChecklistItem] = field(default_factory=list)
    offChainActors: list[OffChainActorEntry] = field(default_factory=list)
    crossContractAccounting: CrossContractAccountingReport = field(
        default_factory=CrossContractAccountingReport,
    )
    notes: str = ""


# ── Phase 4C — Finding proposals (MCP prepare/apply, posture B) ───────────


@dataclass
class FindingProposalTask(_Artefact):
    """One review lead handed to a connected agent to investigate and either
    propose a finding for or clear.

    ``kind`` is ``lead`` (a 4A synthesis work-queue entry) or ``checklist`` (a
    relevant 4B attack-checklist cell); ``target`` is the entry point / contract
    to read; ``context`` bundles the 4A/4B signals; ``priority`` carries the
    work-queue ordering so the agent works the highest-risk leads first.
    """

    taskId: str = ""
    kind: str = ""
    target: str = ""
    objective: str = ""
    priority: int = 0
    context: dict = field(default_factory=dict)
    instructions: str = ""
    #: The typed pre-score (``priority`` Score, ``worthAgentPass`` Noul) and the
    #: ``prefill`` of the closed-vocabulary proposal fields, each with its
    #: decision id; ``state`` is the code the model read. The agent's values
    #: always win. Absent when the model is off. (#3916, #3917)
    jev: dict = field(default_factory=dict)


@dataclass
class FindingProposalTasks(_Artefact):
    """Container of finding-proposal tasks — the *prepare* half of the posture-B
    handshake for Phase 4. The framework emits this deterministically (no LLM
    call); the connected agent reads the source for each task and returns
    proposed findings that the *apply* tool writes back as ``status="proposed"``.
    ``schemaHint`` documents the Finding / suspicious-site shape to return.
    """

    tasks: list[FindingProposalTask] = field(default_factory=list)
    taskCount: int = 0
    schemaHint: dict = field(default_factory=dict)
    notes: str = ""


@dataclass
class FindingProposalApplyResult(_Artefact):
    """Audit record of the *apply* half: which agent-proposed findings / sites
    were written (as ``status="proposed"``) and which were skipped because a
    human had already confirmed a finding at that site — so proposed ≠ confirmed
    stays auditable.
    """

    findingsAdded: list = field(default_factory=list)
    sitesAdded: list = field(default_factory=list)
    skipped: list = field(default_factory=list)
    addedCount: int = 0
    notes: str = ""
    # The accumulating apply history and the agent's proposals, declared here so
    # the shell's write of this model no longer destroys them. Previously
    # `_append_apply_provenance` persisted both and the CLI/MCP callers
    # immediately rewrote the file with a model that declared neither, so the
    # audit trail never survived a single run. (#2364)
    proposals: list = field(default_factory=list)
    runs: list = field(default_factory=list)


# ── surface-sweep.json (#1968) ───────────────────────────────────────────────
#
# Depth ≫ breadth: the pipeline finds one flagship consequence of an
# attacker-controlled input / privileged entrypoint and stops, leaving a *second*
# consequence of the *same* input unenumerated (Karak F-002 reported one
# consequence of attacker-controlled extraData; H-02 is another consequence of
# the same input, never enumerated). This pass enumerates *every* downstream
# security-relevant consequence reachable from each entrypoint, so a reviewer
# works the whole surface rather than stopping at the first strong finding.


@dataclass
class SurfaceConsequence:
    kind: str = ""       # external-call | value-transfer | mint-burn | delegatecall | selfdestruct | state-write | access-check
    line: int = 0
    snippet: str = ""
    note: str = ""
    #: The typed sink-kind answer (or, for a write the name-gated regex missed,
    #: the "security-critical write" answer), with the regex label as
    #: ``heuristicValue``. Absent when the model is off. (#3907)
    jev: dict = field(default_factory=dict)


@dataclass
class EntrypointSweep:
    contract: str = ""
    function: str = ""
    file: str = ""
    line: int = 0
    visibility: str = ""          # external | public
    attackerControlled: bool = False   # reachable with attacker-chosen params
    privileged: bool = False           # gated by an access modifier
    params: list[str] = field(default_factory=list)
    consequences: list[SurfaceConsequence] = field(default_factory=list)
    # true when >1 distinct consequence — the "enumerate them all" signal that a
    # single flagship finding would otherwise leave the rest of unreviewed.
    multiConsequence: bool = False
    #: The typed ``privileged`` / ``attackerControlled`` answers and the
    #: exposure ``rank`` Score, each beside the regex or bucket value as
    #: ``heuristicValue``. Absent when the model is off. (#3907, #3908)
    jev: dict = field(default_factory=dict)


@dataclass
class SurfaceSweep(_Artefact):
    status: str = "run"
    entrypointCount: int = 0
    multiConsequenceCount: int = 0
    entrypoints: list[EntrypointSweep] = field(default_factory=list)
    notes: str = ""


# ── Phase 4C — Manual Findings Collection ────────────────────────────────


@dataclass
class Finding:
    id: str = ""
    lane: str = ""
    status: str = ""
    severity: str = ""
    title: str = ""
    file: str = ""
    line: int = 0
    description: str = ""
    riskCluster: str = ""
    attackObjective: int = 0
    hypothesis: str = ""
    needsPoc: bool = False
    needsFuzz: bool = False
    needsFormal: bool = False


@dataclass
class ManualFindings(_Artefact):
    findings: list[Finding] = field(default_factory=list)
    notes: str = ""


@dataclass
class SuspiciousSite:
    file: str = ""
    function: str = ""
    reason: str = ""
    lane: str = ""
    severity: str = ""
    hypothesis: str = ""
    riskCluster: str = ""


@dataclass
class SuspiciousSites(_Artefact):
    sites: list[SuspiciousSite] = field(default_factory=list)


@dataclass
class ReviewExploitCandidate:
    findingId: str = ""
    lane: str = ""
    title: str = ""
    severity: str = ""
    attackPath: str = ""
    readyForPoc: bool = False
    #: A PoC the auditor wrote somewhere in the target's own test tree, bound to
    #: this finding. `pocScaffoldPath` has exactly one writer — the scaffold
    #: generator — and on Foundry it always ends in `.scaffold`, so a
    #: hand-authored suite had no route to `poc.verified` at all: not a CLI
    #: flag, not an MCP argument, not an artefact field. (#3608)
    pocPath: str = ""
    trustedAdmin: bool = False
    nonExploit: dict = field(default_factory=dict)
    #: What is true once the bug has happened, for exploit prep to find an input for:
    #: ``contract``, ``function``, ``condition``, and optionally ``deploy``, ``setup`` and
    #: ``imports``. See :mod:`audit_core.symbolic_poc`.
    bugCondition: dict = field(default_factory=dict)


@dataclass
class ReviewExploitCandidates(_Artefact):
    candidates: list[ReviewExploitCandidate] = field(default_factory=list)


@dataclass
class UntestedInvariant:
    id: str = ""
    description: str = ""
    category: str = ""
    source: str = ""
    #: The machine-checkable Solidity form, which is the only thing Phase 5 can
    #: compile. The field did not exist, so every invariant a review lane
    #: recorded reached ``invariant_suite`` as prose and was skipped — including
    #: ones whose own text read "AUTHORITY-BINDING INVARIANT (violated ... for
    #: p5 to fuzz)". Phase 2 has a prepare/apply cycle for exactly this and
    #: achieved 70 of 72; Phase 4 had no equivalent and achieved 0 of 20, on the
    #: phase that states the highest-value properties. (#3705)
    expression: str = ""
    expressionLang: str = "solidity"
    #: Why there is no expression, when there is none. An invariant that
    #: genuinely needs an event-log oracle or quantifies over a domain no
    #: fixture can enumerate is honestly untestable, and saying so is a
    #: different claim from saying nothing.
    notes: str = ""


@dataclass
class ProvenInvariant:
    """A property Phase 5 actually proved/verified, carried back to Phase 4.

    Kept in its own list rather than appended to ``invariants``: a consumer
    counting ``len(invariants)`` — the natural reading of the filename — counted
    proven properties as untested and inverted the metric. (#2292)
    """

    property: str = ""
    tool: str = ""
    scope: str = ""
    status: str = "proven"


@dataclass
class UntestedInvariants(_Artefact):
    invariants: list[UntestedInvariant] = field(default_factory=list)
    provenProperties: list[ProvenInvariant] = field(default_factory=list)
    nextInvariantSeq: int = 0


# ── Phase 4C — lane-shard-merge.json (#3330) ─────────────────────────────
# `flock` serialises the p4 recorders on ONE host (#3300) and does nothing for
# lanes in separate containers against a network-backed store. Each lane writes
# its own shard, which no other writer can touch, and this records what the
# single-writer merge folded back in.


@dataclass
class LaneShardSummary:
    """What one lane's shard contributed to the merge."""

    lane: str = ""
    writer: str = ""       # host+pid that produced the shard
    path: str = ""
    findings: int = 0
    sites: int = 0
    candidates: int = 0
    invariants: int = 0


@dataclass
class LaneShardMerge(_Artefact):
    #: ``run`` when there were shards (readable or not); ``no-shards`` when
    #: there were none, which is the normal single-host case rather than a
    #: failure.
    status: str = "no-shards"
    shards: list[LaneShardSummary] = field(default_factory=list)
    merged: int = 0
    findings: int = 0
    sites: int = 0
    candidates: int = 0
    invariants: int = 0
    #: Shards that could not be parsed. Their lanes' records are **missing** from
    #: this run, so this list is the loudest field here.
    unreadableShards: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    #: "empty != clean": a merge that folded nothing because every shard was
    #: unreadable must not read like one that folded nothing because there was
    #: nothing to fold.
    degraded: bool = False
    notes: str = ""


# ── Phase 8.6 — Disclosure & Embargo ─────────────────────────────────────


@dataclass
class DisclosureTimelineEntry:
    day: int = 0             # relative day offset from report delivery (day 0)
    date: str = ""           # ISO date if a report date was supplied
    milestone: str = ""      # report-delivered | vendor-ack | fix-deployed | public-release
    party: str = ""
    note: str = ""


@dataclass
class FindingEmbargo:
    findingId: str = ""
    severity: str = ""
    embargoDays: int = 0
    publicOn: str = ""       # ISO date if a report date was supplied
    track: str = ""          # per-finding disclosure track: coordinated | embargoed | private-live (doc 8.6 §6.4)
    safeHarbor: str = ""     # safe-harbor reference cited for private-live findings (doc 8.6 §6.4)


@dataclass
class DisclosurePlan(_Artefact):
    policy: str = "coordinated"      # coordinated | immediate | embargoed
    reportDate: str = ""
    parties: list[str] = field(default_factory=list)
    timeline: list[DisclosureTimelineEntry] = field(default_factory=list)
    embargoes: list[FindingEmbargo] = field(default_factory=list)
    maxEmbargoDays: int = 0
    readyForPublic: bool = False
    gateRationale: str = ""
    notes: str = ""
    safeHarbor: SafeHarborTerms = field(default_factory=SafeHarborTerms)  # engagement safe-harbor terms surfaced per doc 8.6 §6.4
    # Resolved disclosure-policy inputs (#1294): the engine reads a configurable
    # disclosure-policy.{json,toml} instead of hardcoded tables. These surface
    # which policy was applied so the plan is auditable.
    platform: str = ""               # immunefi | sherlock | code4rena | cantina | ""
    disclosureMode: str = ""         # private-first | contest
    safeHarborTemplate: str = ""     # boilerplate cited on private-live findings
    escalation: list[str] = field(default_factory=list)  # ordered escalation chain (#1246)
    #: p7 records that got no embargo because they are not disclosable — the
    #: duplicates p7's dedup closed, the properties that held, the p5
    #: property-violation rows. Recorded rather than dropped: reading the p7
    #: artefact unfiltered claimed 40 findings against a true 29, and a filter
    #: that leaves no trace is the next version of that. (#3672)
    suppressedRecords: list[ExcludedRecord] = field(default_factory=list)


# ── Phase 9A — Automated Remediation Prep ────────────────────────────────


@dataclass
class FixVerification:
    findingId: str = ""
    commitHash: str = ""
    status: str = ""
    rootCauseAddressed: bool = False
    pocResult: str = ""
    #: pass | fail | not-run. Tri-state on purpose: a boolean-shaped field with
    #: a pessimistic default cannot be told apart from a measured negative, and
    #: consuming one as the other reported "the regression suite fails after the
    #: fix" on 37 findings that had no fix to regress. (#3542)
    regressionResult: str = ""
    #: ``True`` | ``False`` | ``None``. ``None`` is NOT ASSESSED, and it is the
    #: default, because #3542's argument applies unchanged to this field three
    #: lines down from where it was made: an unmeasured value is
    #: indistinguishable from a measured one, and there is no default that is
    #: right. `bool(None) -> False` was already rejected here as a false
    #: negative claim (see `_apply_storage_layout_safe`); leaving `True` was the
    #: same error in the optimistic direction, and it is the dangerous one — 29
    #: findings with no fix at all reported the upgrade layout-safe, while the
    #: 9B review reported `null` for the same 29 and the two artefacts
    #: contradicted each other. `None` matches the 9B shape (#3463) so they
    #: agree. (#3681)
    storageLayoutSafe: bool | None = None
    notes: str = ""
    #: Typed-model answers beside the commit match, the PoC classification and
    #: the regression attribution (#3757, #3761, #3763). Empty, and dropped,
    #: when the model is off.
    jev: dict = field(default_factory=dict)


@dataclass
class DeploymentVerification:
    #: ``True`` | ``False`` | ``None``, where ``None`` is NOT CHECKED and is the
    #: default. These four were plain ``bool``s defaulting to ``False``, so a
    #: target with no deployment at all — a pre-deployment contest snapshot, any
    #: engagement audited before launch — produced an all-``False`` block that
    #: the renderer printed as "Bytecode Match: No / Commit Match: No /
    #: Initializer Called: No / Parameters Correct: No". That is four adverse
    #: findings nobody measured, and it reads as "the deployment WAS verified
    #: and failed every check": wrong bytecode, wrong commit, an uninitialized
    #: proxy. It is #3542's argument again — a pessimistic default in a
    #: boolean-shaped field is indistinguishable from a measured negative — in
    #: the block next door to the one #3542 and #3681 fixed. Flipping the
    #: defaults to ``True`` would have traded these false negatives for false
    #: positives, which is worse; the missing state is "not checked", so it gets
    #: its own value. A genuine mismatch is still ``False`` and still loud.
    #: ``parametersCorrect`` has no measurement path in 9A at all and is
    #: therefore always ``None``; the operator's claim about it lives in
    #: ``operatorAsserted``. (#3720)
    bytecodeMatch: bool | None = None
    commitMatch: bool | None = None
    proxyWiring: str = ""
    initializerCalled: bool | None = None
    parametersCorrect: bool | None = None
    #: ``run`` | ``skipped`` | ``notApplicable``, the same vocabulary
    #: ``storageLayoutDiff`` uses one field down in this artefact (#3680), which
    #: is the sibling block that already got this right. ``notApplicable`` is no
    #: deployment described, ``skipped`` is a deployment described but nothing
    #: checkable, ``run`` is at least one check that actually ran. ``reason``
    #: says which, in words the renderer prints instead of a fabricated "No".
    status: str = "notApplicable"
    reason: str = ""
    verificationLinks: list[str] = field(default_factory=list)
    # Operator-supplied deployment claims that were NOT independently verified
    # (key → asserted value). The bool/str result fields above carry only
    # verified state; anything the operator merely asserted lives here so the
    # deployment block cannot read all-green on unchecked input. (#1223)
    operatorAsserted: dict[str, object] = field(default_factory=dict)


@dataclass
class OperationalReadiness:
    keyManagement: str = ""
    multisigDistribution: str = ""
    emergencyProcedures: str = ""
    monitoring: list[str] = field(default_factory=list)
    notes: str = ""
    #: Per-contract typed-model answers, ``{emergencyStop|keyControl: {contract:
    #: record}}``, beside the text-presence result (#3764). Read by 10.5.
    jev: dict = field(default_factory=dict)


@dataclass
class KnowledgeCaptured:
    bugPatterns: list[str] = field(default_factory=list)
    scannerRules: list[str] = field(default_factory=list)
    invariantTemplates: list[str] = field(default_factory=list)
    flowTemplates: list[str] = field(default_factory=list)
    adversarialMocks: list[str] = field(default_factory=list)
    postEngagementReview: str = ""
    #: ``{bugClass: {findingId: record}}``: each captured finding's class from
    #: a closed taxonomy, beside the verbatim title (#3765).
    jev: dict = field(default_factory=dict)


@dataclass
class ScannerHealth:
    totalRules: int = 0
    newRulesAdded: int = 0
    hitRate: str = ""
    falsePositiveRate: str = ""
    #: What the two rates above were computed from. They used to be derived
    #: from the p6 validated/discarded partition -- an exploit-validation
    #: outcome over already-triaged findings -- while being labelled as the p3
    #: DETECTOR precision figure, so a run whose p6 lane recorded confirmations
    #: without recording rejections printed "101/101 (100%) hit rate, 0/101
    #: (0%) FP rate" over thousands of discarded raw hits. (#3462)
    source: str = ""
    #: Why the rates are blank, when they are. An unmeasurable rate is left
    #: blank and explained rather than printed as 0%.
    skippedReason: str = ""


# ── Phase 9B — Semi-Automated Remediation Review ─────────────────────────


@dataclass
class FixInducedFinding:
    """One hazard a fix diff introduced, located on a line the diff added.

    ``source`` is ``pattern`` (the 9B.4 regex re-scan) or ``rescan`` (the 9B.6
    detector run scoped to the diff). (#3906)
    """

    detector: str = ""
    file: str = ""
    line: int = 0
    source: str = ""
    description: str = ""
    #: ``{realBug: record}``: whether the model judged this hit a real new bug
    #: (#3812). A "no" keeps the hit in the notes and out of the status ladder.
    jev: dict = field(default_factory=dict)


@dataclass
class FixDiffReview:
    findingId: str = ""
    # guard-added | logic-rewrite | access-tightened | removal | unknown
    fixCategory: str = ""
    filesTouched: list[str] = field(default_factory=list)
    suspicious: bool = False
    suspiciousReasons: list[str] = field(default_factory=list)
    newExternalCalls: list[str] = field(default_factory=list)
    newStorageVars: list[str] = field(default_factory=list)
    newPrivilegedPaths: list[str] = field(default_factory=list)
    #: True / False / None = NOT ASSESSED. A boolean cannot express "I did not
    #: look", and the `True` default was asserted for all 46 findings on a run
    #: with no fix branch at all -- then copied back onto
    #: `remediation.json.fixes[].storageLayoutSafe` by `apply_layout_verdicts`,
    #: and re-asserted at render time by `"Yes" if r.get(..., True)`. (#3463)
    storageLayoutSafe: bool | None = None
    incompleteFix: bool = False
    incompleteFixLocations: list[str] = field(default_factory=list)
    fixInducedHits: list[str] = field(default_factory=list)
    # 9B.6 — findings from a real detector run scoped to the fix diff's added lines
    diffScopedFindings: list[str] = field(default_factory=list)
    #: Both re-scans above as structured rows (file, line, detector). The two
    #: string lists only ever reached ``regressionRiskNotes`` as prose, so a fix
    #: that introduced a new reentrancy or unchecked call was still reported
    #: ``fixed``: a regression the framework itself detected could not block
    #: sign-off. ``derive_statuses`` reads this list. (#3906)
    fixInducedFindings: list[FixInducedFinding] = field(default_factory=list)
    #: fix | mitigation | unknown. Defaulted to `fix` for every finding on a run
    #: where nothing was read, which `derive_statuses` then consults. Only
    #: promoted off `unknown` when a diff was actually read. (#3463)
    classification: str = "unknown"
    notes: str = ""
    #: Typed-model answers about this fix (#3766 to #3813), each beside the
    #: heuristic value it sits next to. Empty, and dropped, with the model off.
    jev: dict = field(default_factory=dict)


@dataclass
class RemediationReview(_Artefact):
    reviews: list[FixDiffReview] = field(default_factory=list)
    regressionRiskNotes: list[str] = field(default_factory=list)
    incompleteFixes: list[str] = field(default_factory=list)
    notes: str = ""
    # True when there was nothing to review because remediation.json was
    # missing/empty (no fixes), so an empty review reads as "nothing reviewed /
    # unknown" rather than a "clean review". Default False. (#1279)
    degraded: bool = False


# ── Phase 9C — Manual Remediation finalisation ───────────────────────────


@dataclass
class RemediationStatus:
    findingId: str = ""
    # fixed | partial | mitigated | acknowledged | disputed
    status: str = ""
    verdict: str = ""  # accept | reject
    note: str = ""
    #: The typed-model signals the status ladder read for this finding: a
    #: confirmed fix-induced bug (#3812), the root-cause verdict (#3813).
    jev: dict = field(default_factory=dict)


@dataclass
class ResidualRisk:
    findingId: str = ""
    description: str = ""
    severity: str = ""
    owner: str = ""
    mitigation: str = ""


@dataclass
class RemediationSignoff:
    auditor: str = ""
    date: str = ""
    verifiedCommitRange: str = ""
    fixReviewLetter: str = ""
    signed: bool = False
    #: Every condition that refused the signature, in words. `signed: false`
    #: carried no reason, so an operator had to bisect the inputs to find which
    #: of five gates fired — and the one that fired most often was a truthiness
    #: test on a free-text field, which is exactly the kind of gate you cannot
    #: guess at. Empty when signed. (#3683)
    blockedBy: list[str] = field(default_factory=list)


@dataclass
class Remediation(_Artefact):
    fixes: list[FixVerification] = field(default_factory=list)
    deployment: DeploymentVerification = field(
        default_factory=DeploymentVerification,
    )
    operationalReadiness: OperationalReadiness = field(
        default_factory=OperationalReadiness,
    )
    knowledgeCaptured: KnowledgeCaptured = field(
        default_factory=KnowledgeCaptured,
    )
    scannerHealth: ScannerHealth = field(default_factory=ScannerHealth)
    # 9A.6 — the fix ORDER. Built from the p2 mitigation cut-set when its guards
    # survive gating on the target profile and join to real findings, and from
    # the audit's own findings (severity first, grouped by root cause) when they
    # do not. Every row carries `findingIds`.
    #
    # It used to be the cut set passed straight through, unjoined on purpose:
    # a cut-set entry is an attack-tree leaf, `fixes` is keyed by finding id, and
    # joining two id-spaces looked like the kind of guess that ships a
    # 0%-hit-rate join (#3376). But this is the ONLY machine-readable fix order
    # p9 emits, so unjoined was not neutral -- on one engagement all fourteen
    # rows were stock guards with no findingId, five of them hardening an upgrade
    # path an EIP-1167 clone factory does not have, and four Criticals were
    # absent. (#3464)
    mitigationPriority: list[dict] = field(default_factory=list)
    #: Why the order above looks the way it does: which guards were gated out,
    #: which closed no finding, and whether the cut set was usable at all. (#3464)
    mitigationPriorityNotes: str = ""
    #: The phase's only MECHANICAL upgrade-safety check: the fix branch's
    #: storage layout diffed against the baseline p1 captured at the audited
    #: commit. It had no model field, so 9A wrote the key straight into the JSON
    #: and 9C's dataclass round-trip deleted it — the check's cost was paid and
    #: its answer thrown away, a breaking layout change dropped exactly like a
    #: clean one. Same shape as #1219 and #3542, a later writer zeroing an
    #: earlier writer's output. `status` is `run` | `skipped` | `notApplicable`;
    #: `skipped` is the honest answer when there is no head distinct from the
    #: baseline (#3679). (#3680)
    storageLayoutDiff: dict = field(default_factory=dict)
    # 9B — semi-automated fix-diff review
    review: RemediationReview = field(default_factory=RemediationReview)
    # 9C — manual finalisation
    statuses: list[RemediationStatus] = field(default_factory=list)
    residualRisks: list[ResidualRisk] = field(default_factory=list)
    signoff: RemediationSignoff = field(default_factory=RemediationSignoff)


# ── vm-semantic-diff.json ──────────────────────────────────────────────────


@dataclass
class ChainSemanticProfile:
    chain: str = ""
    addressFormat: str = ""
    integerModel: str = ""
    authModel: str = ""
    replayProtection: str = ""
    storageModel: str = ""
    callbackModel: str = ""
    txOrdering: str = ""
    feeModel: str = ""
    encodingModel: str = ""
    failureModel: str = ""
    upgradeModel: str = ""
    notes: str = ""


@dataclass
class SemanticMismatch:
    id: str = ""
    category: str = ""
    sourceEnv: str = ""
    destEnv: str = ""
    difference: str = ""
    impact: str = ""
    invariants: list[str] = field(default_factory=list)
    testIdeas: list[str] = field(default_factory=list)
    confidence: str = ""
    riskScore: float = 0.0


@dataclass
class SuggestedInvariant:
    id: str = ""
    mismatchId: str = ""
    description: str = ""
    category: str = ""


@dataclass
class SuggestedHarness:
    id: str = ""
    mismatchId: str = ""
    description: str = ""
    targetFunction: str = ""
    testStrategy: str = ""


@dataclass
class VmSemanticDiffInput:
    source: ChainSemanticProfile = field(default_factory=ChainSemanticProfile)
    dest: ChainSemanticProfile = field(default_factory=ChainSemanticProfile)
    notes: str = ""


@dataclass
class VmSemanticDiffReport(_Artefact):
    source: ChainSemanticProfile = field(default_factory=ChainSemanticProfile)
    dest: ChainSemanticProfile = field(default_factory=ChainSemanticProfile)
    mismatches: list[SemanticMismatch] = field(default_factory=list)
    suggestedInvariants: list[SuggestedInvariant] = field(default_factory=list)
    suggestedHarnesses: list[SuggestedHarness] = field(default_factory=list)
    riskSummary: str = ""
    notes: str = ""


# ── message-lifecycle.json ─────────────────────────────────────────────────


@dataclass
class PacketField:
    name: str = ""
    type: str = ""
    required: bool = True
    description: str = ""
    validationRule: str = ""


@dataclass
class ChannelDescriptor:
    channelId: str = ""
    sourceChain: str = ""
    destChain: str = ""
    protocol: str = ""
    version: str = ""
    identityFields: list[str] = field(default_factory=list)
    notes: str = ""


@dataclass
class MsgLifecycleState:
    name: str = ""
    description: str = ""
    terminal: bool = False


@dataclass
class MsgTransition:
    fromState: str = ""
    toState: str = ""
    action: str = ""
    guard: str = ""
    notes: str = ""


@dataclass
class ReplayClass:
    name: str = ""
    description: str = ""
    category: str = ""
    mitigations: list[str] = field(default_factory=list)


@dataclass
class EdgeCaseScenario:
    id: str = ""
    title: str = ""
    preconditions: list[str] = field(default_factory=list)
    transitionSequence: list[str] = field(default_factory=list)
    safetyInvariant: str = ""
    failureMode: str = ""
    severityHypothesis: str = ""
    replayClass: str = ""
    recommendedHarness: str = ""
    #: "target" when the lifecycle came from this contract's own states, or
    #: "template" when it came from the generic default. Without it, the standard
    #: verify/commit/clear edge cases read as findings about a protocol that has
    #: no such states — they describe the tool's template, not the code. (#3313)
    derivedFrom: str = ""


@dataclass
class MessageLifecycleInput:
    channel: ChannelDescriptor = field(default_factory=ChannelDescriptor)
    packetFields: list[PacketField] = field(default_factory=list)
    nonceSemantics: str = ""
    guidSemantics: str = ""
    payloadHashSemantics: str = ""
    states: list[MsgLifecycleState] = field(default_factory=list)
    transitions: list[MsgTransition] = field(default_factory=list)
    replayClasses: list[ReplayClass] = field(default_factory=list)
    notes: str = ""


@dataclass
class MessageLifecycleReport(_Artefact):
    channel: ChannelDescriptor = field(default_factory=ChannelDescriptor)
    packetFields: list[PacketField] = field(default_factory=list)
    states: list[MsgLifecycleState] = field(default_factory=list)
    transitions: list[MsgTransition] = field(default_factory=list)
    replayClasses: list[ReplayClass] = field(default_factory=list)
    edgeCases: list[EdgeCaseScenario] = field(default_factory=list)
    validationErrors: list[str] = field(default_factory=list)
    # Lifecycle states not reachable from the entry state over the transition
    # graph (the graph.dl reachability closure, #2016/#2017) — a state a message
    # can never enter is a modelling / wiring bug. Empty for a well-formed
    # lifecycle. (#2017)
    unreachableStates: list[str] = field(default_factory=list)
    riskSummary: str = ""
    notes: str = ""
    #: ``run`` | ``not-applicable``. A single-chain target has no message
    #: lifecycle, and synthesising one from the default template produced a
    #: 12-state machine and a CRITICAL risk summary for a protocol with no
    #: messaging surface at all. (#3471)
    status: str = "run"
    skippedReason: str = ""


# ── Phase 2.7: Config Interaction Analysis ─────────────────────────────


@dataclass
class ConfigSurface:
    """A named configuration surface (e.g. 'defaultSendLib', 'oappOverride')."""

    name: str = ""
    module: str = ""
    setter: str = ""
    setterRole: str = ""
    defaultValue: str = ""
    overrideValue: str = ""
    gracePeriod: str = ""
    notes: str = ""


@dataclass
class ConfigNode:
    """A node in the configuration precedence graph."""

    id: str = ""
    label: str = ""
    module: str = ""
    nodeType: str = ""
    era: str = ""
    trusted: bool = True
    notes: str = ""


@dataclass
class ConfigEdge:
    """A directed edge in the configuration graph (precedence or dependency)."""

    source: str = ""
    target: str = ""
    edgeType: str = ""
    label: str = ""
    notes: str = ""


@dataclass
class ResolutionTrace:
    """Trace showing how a configuration value is resolved for a given message."""

    messageId: str = ""
    configKey: str = ""
    resolvedValue: str = ""
    chain: list[str] = field(default_factory=list)
    era: str = ""
    notes: str = ""


@dataclass
class ConfigScenario:
    """A dangerous configuration interaction scenario."""

    id: str = ""
    title: str = ""
    description: str = ""
    category: str = ""
    severity: str = "medium"
    preconditions: list[str] = field(default_factory=list)
    affectedModules: list[str] = field(default_factory=list)
    failureMode: str = ""
    hypothesis: str = ""
    invariantTest: str = ""
    notes: str = ""


@dataclass
class SuspiciousTransition:
    """A config state transition that may be unsafe for in-flight messages."""

    id: str = ""
    fromEra: str = ""
    toEra: str = ""
    changedSurface: str = ""
    risk: str = ""
    inFlightImpact: str = ""
    mitigatedByGrace: bool = False
    notes: str = ""


@dataclass
class ConfigInteractionInput:
    """Input for config interaction analysis."""

    surfaces: list[ConfigSurface] = field(default_factory=list)
    nodes: list[ConfigNode] = field(default_factory=list)
    edges: list[ConfigEdge] = field(default_factory=list)
    protocol: str = ""
    sourceChain: str = ""
    destChain: str = ""
    eras: list[str] = field(default_factory=list)
    annotations: dict[str, str] = field(default_factory=dict)
    notes: str = ""


@dataclass
class ConfigInteractionReport(_Artefact):
    """Output of config interaction analysis."""

    surfaces: list[ConfigSurface] = field(default_factory=list)
    nodes: list[ConfigNode] = field(default_factory=list)
    edges: list[ConfigEdge] = field(default_factory=list)
    resolutionTraces: list[ResolutionTrace] = field(default_factory=list)
    scenarios: list[ConfigScenario] = field(default_factory=list)
    suspiciousTransitions: list[SuspiciousTransition] = field(default_factory=list)
    validationErrors: list[str] = field(default_factory=list)
    riskSummary: str = ""
    notes: str = ""


# ── Phase 2.8: OApp Integration Misuse Analysis ───────────────────────


@dataclass
class IntegrationSurface:
    """A hook or integration surface exposed by the protocol to OApps."""

    name: str = ""
    hookType: str = ""
    module: str = ""
    description: str = ""
    callerRestriction: str = ""
    canRevert: bool = True
    mutatesState: bool = False
    notes: str = ""


@dataclass
class MisuseScenario:
    """A scenario where an OApp misuses or is misused through a hook."""

    id: str = ""
    title: str = ""
    targetHook: str = ""
    violatedAssumption: str = ""
    category: str = ""
    severity: str = "medium"
    protocolConsequence: str = ""
    oappConsequence: str = ""
    preconditions: list[str] = field(default_factory=list)
    recommendedHarness: str = ""
    mitigationNote: str = ""
    faultClass: str = ""
    notes: str = ""


@dataclass
class HostileOAppProfile:
    """A reusable hostile mock OApp profile for dynamic analysis."""

    id: str = ""
    name: str = ""
    description: str = ""
    behaviour: str = ""
    targetHooks: list[str] = field(default_factory=list)
    setupCode: str = ""
    notes: str = ""


@dataclass
class ProtocolAssumption:
    """An assumption the protocol makes about OApp behaviour."""

    id: str = ""
    assumption: str = ""
    surface: str = ""
    violationImpact: str = ""
    checkType: str = ""
    invariant: str = ""
    notes: str = ""


@dataclass
class OAppIntegrationInput:
    """Input for OApp integration misuse analysis."""

    surfaces: list[IntegrationSurface] = field(default_factory=list)
    protocol: str = ""
    hasComposeHook: bool = False
    hasMessageInspector: bool = False
    hasOrderedNonce: bool = False
    hasTrustedPeerMapping: bool = False
    hasDelegateConfig: bool = False
    hasRefundHandling: bool = False
    hasDecimalConversion: bool = False
    hasRetryMechanism: bool = False
    annotations: dict[str, str] = field(default_factory=dict)
    notes: str = ""


@dataclass
class OAppIntegrationReport(_Artefact):
    """Output of OApp integration misuse analysis."""

    surfaces: list[IntegrationSurface] = field(default_factory=list)
    scenarios: list[MisuseScenario] = field(default_factory=list)
    hostileProfiles: list[HostileOAppProfile] = field(default_factory=list)
    assumptions: list[ProtocolAssumption] = field(default_factory=list)
    validationErrors: list[str] = field(default_factory=list)
    riskSummary: str = ""
    notes: str = ""
    #: ``run`` | ``not-applicable``. A target with no OApp surface and no named
    #: protocol has nothing to misuse; generating scenarios from the default
    #: surfaces reported a high-severity finding "detected" on a single-chain
    #: protocol. (#3471)
    status: str = "run"
    skippedReason: str = ""


# ── Cross-Chain Code Scan Results ────────────────────────────────────


@dataclass
class MessagePatternHit:
    """A cross-chain message pattern found in source code."""

    file: str = ""
    line: int = 0
    pattern: str = ""  # "send" | "receive" | "verify" | "commit" | "clear" | "retry" | "nonce-check" | "guid-check" | "encode" | "decode"
    snippet: str = ""
    contract: str = ""
    function: str = ""


@dataclass
class ConfigSurfaceHit:
    """A config surface or setter found in source code."""

    file: str = ""
    line: int = 0
    name: str = ""
    setter: str = ""
    setterRole: str = ""  # "owner" | "admin" | "delegate" | "anyone"
    hasGracePeriod: bool = False
    hasDefault: bool = False
    hasOverride: bool = False
    snippet: str = ""


@dataclass
class OAppFeatureHit:
    """An OApp feature flag detected from source code."""

    feature: str = ""  # maps to OAppIntegrationInput boolean fields
    file: str = ""
    line: int = 0
    snippet: str = ""
    confidence: str = ""  # "high" | "medium" | "low"


@dataclass
class CrossChainBugCandidate:
    """A potential cross-chain bug found by direct code detection."""

    id: str = ""
    category: str = ""  # "missing-nonce-check" | "unguarded-receive" | "no-replay-protection" | "config-no-grace" | "unsafe-decode" | "missing-peer-check" | "missing-eid-check" | "compose-revert-risk" | "unbounded-retry"
    severity: str = ""  # "critical" | "high" | "medium" | "low"
    file: str = ""
    line: int = 0
    contract: str = ""
    function: str = ""
    snippet: str = ""
    description: str = ""
    hypothesis: str = ""


@dataclass
class CrossChainCodeScanReport(_Artefact):
    """Combined results from cross-chain code scanning."""

    messagePatterns: list[MessagePatternHit] = field(default_factory=list)
    configSurfaces: list[ConfigSurfaceHit] = field(default_factory=list)
    oappFeatures: list[OAppFeatureHit] = field(default_factory=list)
    bugCandidates: list[CrossChainBugCandidate] = field(default_factory=list)
    totalFilesScanned: int = 0
    #: Why an empty result is not a clean one. `totalFilesScanned: 0` with an
    #: empty `bugCandidates` and no note is byte-identical to a genuine
    #: no-cross-chain-surface finding — the verdict and the failure were the same
    #: bytes. `config_interaction_analysis` embeds this very block and refuses to
    #: draw a verdict from it; this copies that shape. (#3573, #3510)
    skippedReason: str = ""
    notes: str = ""


# ── message-catalog.json (#1977 cross-chain world model) ─────────────────────
#
# Every cross-chain message as a typed edge srcFn → (payload) → dstHandler, plus
# the delivery semantics that decide which attacks are in scope (ordered vs
# unordered, replay/nonce protection, peer authentication, failability). A wrong
# delivery-semantics assumption is load-bearing: it turns a real replay/reorder
# bug into a miss or invents a false one, so the catalog states each edge's
# semantics explicitly from the detected patterns.


@dataclass
class MessageEdge:
    id: str = ""
    srcContract: str = ""
    srcFunction: str = ""    # the function that sends
    srcFile: str = ""
    srcLine: int = 0
    dstContract: str = ""
    dstHandler: str = ""     # the function that receives/handles it
    dstFile: str = ""
    dstLine: int = 0
    payloadShape: str = ""   # best-effort encode/decode signature, or "opaque"
    # delivery semantics — the attack surface each edge exposes
    ordered: bool = False           # ordered-nonce delivery enforced
    replayProtected: bool = False   # nonce/guid dedup present
    peerAuthenticated: bool = False  # trusted-remote / peer check present
    failable: bool = True           # message can fail / be retried
    notes: str = ""
    #: The typed per-edge answers behind the four delivery flags and the
    #: handler pairing, each with its decision id and the protocol-wide flag
    #: as ``heuristicValue``. Absent when the model is off. (#3858)
    jev: dict = field(default_factory=dict)


@dataclass
class MessageCatalog(_Artefact):
    status: str = "run"
    edges: list[MessageEdge] = field(default_factory=list)
    sendSites: int = 0
    receiveSites: int = 0
    # send sites with no local receive handler — the message is delivered to
    # *another instance* (the cross-instance edge the single-contract view misses).
    crossInstanceSends: list[str] = field(default_factory=list)
    notes: str = ""


# ── cross-instance-invariants.json (#1977) ───────────────────────────────────
#
# The ~5 global invariant families that cover ~18 of the LEND 24 Highs — the
# properties that only exist *across* instances and so are invisible to a
# single-instance analysis: conservation (Σ across chains), valuation coherence
# (right chain's rate/token/decimals), ordering/atomicity (lock-before-act),
# round-trip mirror consistency, and message liveness (no stuck channel). Emitted
# as machine-checkable schemas the p5 two-instance harness compiles into asserts.


@dataclass
class CrossInstanceInvariant:
    id: str = ""
    # conservation | valuation-coherence | ordering-atomicity |
    # round-trip-mirror | message-liveness
    family: str = ""
    description: str = ""
    # a machine-checkable expression template over the instance set, e.g.
    # "Σ_i instance[i].totalBorrows <= Σ_i instance[i].totalCollateral"
    expression: str = ""
    scope: list[str] = field(default_factory=list)   # instances/chains it spans
    relatedMessages: list[str] = field(default_factory=list)  # message-edge ids
    # the graded LEND Highs this family covers, for traceability
    coversExamples: list[str] = field(default_factory=list)
    confidence: str = ""     # "" = deterministic template
    tested: bool = False     # is there a harness that checks it?
    #: The typed ledger / backing binding, with decision ids and the
    #: positional pick as ``heuristicValue``. Absent when the model is off.
    #: (#3862)
    jev: dict = field(default_factory=dict)


@dataclass
class CrossInstanceInvariants(_Artefact):
    status: str = "run"
    instanceCount: int = 0
    invariants: list[CrossInstanceInvariant] = field(default_factory=list)
    notes: str = ""


# ── two-instance-harness.json (#1977) ────────────────────────────────────────
#
# A p5 adversarial harness scaffold that deploys the protocol on ≥2 simulated
# chains and routes messages through a mock endpoint the fuzzer controls
# (delay / reorder / drop / duplicate / replay), asserting the Σ-invariants. This
# is the piece that mechanically catches the reorder/replay Highs. The scaffold
# is generated to disk (a Foundry .t.sol under test/audit-core/) with clearly
# marked wiring TODOs; the manifest records what was generated.


@dataclass
class TwoInstanceHarness(_Artefact):
    #: scaffolded = the .t.sol was written; not-applicable = the target has no
    #: cross-instance surface; not-scaffolded = deliberately skipped
    #: (``--skip-tools``). The last two used to also report "scaffolded" with an
    #: empty scaffoldPath, so a consumer could not tell them apart. (#2326)
    status: str = "scaffolded"       # scaffolded | not-applicable | not-scaffolded | wired | run
    srcInstance: str = ""            # e.g. "chain A"
    dstInstance: str = ""            # e.g. "chain B"
    relayerAdversary: list[str] = field(default_factory=list)  # delay/reorder/drop/…
    #: Cross-instance invariant ids carried into the scaffold's header. This is
    #: the tool's INPUT, and is not coverage.
    scaffoldedInvariants: list[str] = field(default_factory=list)
    #: Ids the emitted scaffold can actually break on. It used to hold every id
    #: handed in, which is structurally impossible: the scaffold emits two
    #: ``invariant_*`` functions and only one of them maps to an id at all, so a
    #: five-invariant input reported five asserted invariants over one un-wired
    #: ``revert``. p6/p7/p8 read this as p5 coverage. (#3712)
    assertedInvariants: list[str] = field(default_factory=list)  # invariant ids
    scaffoldPath: str = ""           # generated .t.sol relative path
    generatedFiles: list[str] = field(default_factory=list)
    wiringTodos: list[str] = field(default_factory=list)
    #: Bridge assume-guarantee mismatches handed over by
    #: ``bridge-interface-contracts.json`` (#3366), each as the concrete
    #: adversary sequence that would exhibit it. A mismatch is a claim about the
    #: *interface*; this harness is the only thing that can witness it, which is
    #: why the two are wired together rather than reported side by side.
    witnessScenarios: list[str] = field(default_factory=list)
    #: Why nothing was scaffolded, when ``status`` is not "scaffolded". (#2326)
    skippedReason: str = ""
    notes: str = ""


# ── Phase 2.9: Assumption Liveness Analysis ──────────────────────────


@dataclass
class RecoveryPath:
    """How a failed assumption can be recovered from."""

    id: str = ""
    description: str = ""
    permissionless: bool = False
    requiredRole: str = ""
    estimatedCost: str = ""
    steps: list[str] = field(default_factory=list)
    timeEstimate: str = ""


@dataclass
class OperationalBurden:
    """Captures operator and user burden when an assumption fails."""

    operatorActions: list[str] = field(default_factory=list)
    userActions: list[str] = field(default_factory=list)
    monitoringHooks: list[str] = field(default_factory=list)
    estimatedDowntime: str = ""
    requiresGovernance: bool = False


@dataclass
class AssumptionLedgerRow:
    """Single row in the assumption ledger."""

    id: str = ""
    statement: str = ""
    owner: str = ""
    dependencyType: str = ""
    whatBreaksIfFalse: str = ""
    detectability: str = ""
    recoverability: str = ""
    permissionlessRecovery: bool = False
    whoPaysRecoveryCost: str = ""
    impactClass: str = ""
    status: str = "unverified"  # verified | unverified | contradicted
    source: str = ""
    notes: str = ""
    #: The typed Choice behind each ledger column, with its decision id and
    #: the keyword-ladder value as ``heuristicValue``. Absent when the model
    #: is off. (#3871)
    jev: dict = field(default_factory=dict)


@dataclass
class LivenessScenario:
    """A weird-condition scenario that can cause operational failure."""

    id: str = ""
    title: str = ""
    triggeringAssumptions: list[str] = field(default_factory=list)
    symptoms: list[str] = field(default_factory=list)
    impactClass: str = ""
    category: str = ""
    severity: str = "medium"
    recoveryPath: RecoveryPath = field(default_factory=RecoveryPath)
    operationalBurden: OperationalBurden = field(default_factory=OperationalBurden)
    recommendedTests: list[str] = field(default_factory=list)
    mitigationNote: str = ""


@dataclass
class AssumptionLivenessInput:
    """Input for assumption liveness analysis."""

    manualAssumptions: list[str] = field(default_factory=list)
    environmentAssumptions: list[str] = field(default_factory=list)
    configDependencies: list[str] = field(default_factory=list)
    externalActorAssumptions: list[str] = field(default_factory=list)
    timingAssumptions: list[str] = field(default_factory=list)
    feeAssumptions: list[str] = field(default_factory=list)
    protocol: str = ""
    annotations: dict[str, str] = field(default_factory=dict)
    priorPhaseArtifacts: list[str] = field(default_factory=list)
    notes: str = ""


@dataclass
class AssumptionLivenessReport(_Artefact):
    """Output of assumption liveness analysis."""

    ledger: list[AssumptionLedgerRow] = field(default_factory=list)
    scenarios: list[LivenessScenario] = field(default_factory=list)
    validationErrors: list[str] = field(default_factory=list)
    riskSummary: str = ""
    notes: str = ""


# ── Phase 2.10: Scenario Harness Generator ──────────────────────────────


@dataclass
class HarnessScenario:
    """A single generated test harness scenario."""

    id: str = ""
    title: str = ""
    category: str = ""
    severity: str = "medium"
    setupSteps: list[str] = field(default_factory=list)
    actionSteps: list[str] = field(default_factory=list)
    assertionSteps: list[str] = field(default_factory=list)
    #: The machine-readable half of ``actionSteps``: ``{contract, function,
    #: args, fromStep}`` rows a lowerer can consume without parsing English.
    #: p5's ``scenario_seeds`` matched the prose against the handler's driven
    #: ABI names, and every scenario opens with `Deploy …` / `Initialize …` /
    #: `Configure state to violate: …` — so the two shapes never intersected and
    #: the lowering rate was 0 by construction on any target. The prose stays
    #: for humans; this is what the lowerer reads. (#3599)
    calls: list[dict] = field(default_factory=list)
    preConditions: list[str] = field(default_factory=list)
    postConditions: list[str] = field(default_factory=list)
    sourcePhase: str = ""
    sourceArtifact: str = ""
    framework: str = ""


@dataclass
class ScenarioHarnessInput:
    """Input for scenario harness generator."""

    protocol: str = ""
    framework: str = ""
    priorArtifacts: list[str] = field(default_factory=list)
    focusCategories: list[str] = field(default_factory=list)
    notes: str = ""


@dataclass
class ScenarioHarnessReport(_Artefact):
    """Output of scenario harness generator."""

    scenarios: list[HarnessScenario] = field(default_factory=list)
    validationErrors: list[str] = field(default_factory=list)
    summary: str = ""
    #: Per-generator ``{generator, scenarios}``. Eight generators run and which
    #: of them found no input was never recorded, so a bare `0` could not be
    #: told from "6 of 8 inputs were absent". (#3659)
    byGenerator: list[dict] = field(default_factory=list)
    #: Set when the count is zero AND the generators had nothing to read. The
    #: p5 seeded-fuzzing lane this feeds then reports a skip rather than an
    #: empty result nobody can trace. (#3659)
    skippedReason: str = ""
    degraded: bool = False
    notes: str = ""


# ── Phase 2.11: State Machine Analysis ──────────────────────────────────


@dataclass
class StateMachineTransition:
    """A single state transition edge."""

    fromState: str = ""
    toState: str = ""
    function: str = ""
    guard: str = ""
    modifierGuard: str = ""
    accessRole: str = ""
    file: str = ""
    line: int = 0
    #: ``"precondition"`` when this edge was promoted from a function that only
    #: READS the state variable (an entry guard), not one that writes it. Such a
    #: function cannot be a transition, so the A4 no-access-control pass must not
    #: report it: `balancesOf` and `validOrderHash` are both `view`, and four of
    #: eighteen emitted risks on one target were this shape at severity high.
    #: (#3509)
    kind: str = ""
    #: The declared state mutability of the function, when it could be read
    #: (``"view"`` / ``"pure"`` / ``""``). A `view` function writes nothing.
    mutability: str = ""


@dataclass
class StateMachineRisk:
    """A risk found in a state machine."""

    category: str = ""
    severity: str = ""
    contract: str = ""
    function: str = ""
    fromState: str = ""
    toState: str = ""
    description: str = ""
    #: ``modelSignal``: the typed answer to the signal this risk cannot
    #: decide on its own (is a backward transition intended, is a transition
    #: access-controlled), with its decision id. It orders the risks and never
    #: removes one. Absent when the model is off. (#3868)
    jev: dict = field(default_factory=dict)


@dataclass
class EnumWithoutMachine:
    """A discovered enum that produced no state machine, and why. (#3701)

    ``usage`` names the declaration shapes the extractor could see the type in
    (``struct-field``, ``mapping-value``, ``function-parameter``, …), so a
    reader can tell "this enum holds no contract state" apart from "the
    extractor could not see the state it holds".
    """

    enum: str = ""
    declaredIn: str = ""
    file: str = ""
    members: list[str] = field(default_factory=list)
    usage: list[str] = field(default_factory=list)
    reason: str = ""


@dataclass
class StateMachine:
    """A reconstructed state machine from a single enum + state variable."""

    enumName: str = ""
    enumMembers: list[str] = field(default_factory=list)
    stateVariable: str = ""
    contract: str = ""
    file: str = ""
    transitions: list[StateMachineTransition] = field(default_factory=list)
    entryState: str = ""
    terminalStates: list[str] = field(default_factory=list)
    unreachableStates: list[str] = field(default_factory=list)
    #: How the lifecycle is encoded: ``""``/``enum`` for the enum extraction,
    #: else the non-enum shape it was promoted from (``boolean-flag``,
    #: ``sentinel-field``, ``mapping-commitment``, ``boolean-set``). A detected
    #: lifecycle that stayed in the ``nonEnumLifecycles`` side field reached no
    #: consumer, so `design_model_check` fell back to bare function names and
    #: built a model whose every action had `guard: "TRUE"` and no effect.
    #: Detecting a lifecycle and not emitting it as a machine is equivalent to
    #: not detecting it. (#3411)
    shape: str = ""
    #: ``terminal``: per dead-end state, the typed answer to "is this a
    #: terminal state by design?" (the signal #2549 withholds), with its
    #: decision id. Read by the p4 lifecycle review. Absent when the model is
    #: off. (#3868)
    jev: dict = field(default_factory=dict)


@dataclass
class StateMachineReport(_Artefact):
    """Output of state machine analysis."""

    machines: list[StateMachine] = field(default_factory=list)
    risks: list[StateMachineRisk] = field(default_factory=list)
    diagrams: list[str] = field(default_factory=list)
    totalEnumsFound: int = 0
    totalTransitionsExtracted: int = 0
    #: Lifecycles encoded WITHOUT a Solidity enum — a sentinel field, a mapping
    #: commitment, a boolean flag pair. Extraction recognised only the enum
    #: spelling, so a textbook prepared→fulfilled|cancelled machine reported
    #: "0 machines" and the whole lifecycle bug class went unexamined. (#3309)
    nonEnumLifecycles: list[dict] = field(default_factory=list)
    #: The shapes actually searched, so "none detected" is readable against how
    #: hard anyone looked.
    shapesSearched: list[str] = field(default_factory=list)
    #: Every discovered enum that produced NO machine, with the reason. Machine
    #: assembly iterates state VARIABLES, so an enum whose state lives in a
    #: struct field or a mapping value contributes nothing — and used to be
    #: dropped in silence, leaving `totalEnumsFound: 7` beside `machines: 0`
    #: with no way to tell coverage from a crash. Entries are
    #: `{enum, declaredIn, file, members, usage, reason}`. (#3701)
    enumsWithoutMachines: list[EnumWithoutMachine] = field(default_factory=list)
    #: What this extraction does not cover on THIS target, in plain words.
    coverageLimitations: list[str] = field(default_factory=list)
    notes: str = ""


# ── Economic Modeling — Attack Profitability ──────────────────────────


@dataclass
class AttackCostBreakdown:
    gasCostUsd: str = ""
    flashLoanFeeUsd: str = ""
    capitalCostUsd: str = ""
    mevCostUsd: str = ""
    totalCostUsd: str = ""
    notes: str = ""


@dataclass
class AttackProfitabilityResult:
    """Quantitative profitability assessment for a single exploit candidate."""

    candidateId: str = ""
    title: str = ""
    classification: str = ""
    extractableValueUsd: str = ""
    costs: AttackCostBreakdown = field(default_factory=AttackCostBreakdown)
    netProfitUsd: str = ""
    profitabilityRatio: str = ""
    minimumTvlRequiredUsd: str = ""
    flashLoanFeasible: bool = False
    repeatableBlocks: str = ""
    economicSeverity: str = ""  # critical | high | medium | low | negligible
    notes: str = ""


@dataclass
class AttackProfitabilityReport(_Artefact):
    results: list[AttackProfitabilityResult] = field(default_factory=list)
    tvlContext: str = ""
    chainGasPrice: str = ""
    #: Why the estimates below are undetermined, when they are. An absent
    #: value-at-risk used to be converted into `economicSeverity: negligible`
    #: and `profitabilityRatio: -1.0x` on every row, which is the dangerous
    #: direction: a severity analyst reading `negligible` on a 100%-of-TVL drain
    #: has been actively misled. This names the missing input and the scope key
    #: that supplies it. (#3435, #3436)
    coverageLimitation: str = ""
    notes: str = ""


# ── Economic Modeling — Liquidation Cascade ───────────────────────────


@dataclass
class LiquidationPosition:
    positionId: str = ""
    collateralToken: str = ""
    debtToken: str = ""
    collateralValueUsd: str = ""
    debtValueUsd: str = ""
    healthFactor: str = ""
    liquidationThreshold: str = ""
    liquidationPenalty: str = ""


@dataclass
class CascadeStep:
    step: int = 0
    trigger: str = ""
    liquidatedPositions: list[str] = field(default_factory=list)
    priceImpactPercent: str = ""
    badDebtUsd: str = ""
    notes: str = ""


@dataclass
class LiquidationCascadeReport(_Artefact):
    protocol: str = ""
    exposedPositions: list[LiquidationPosition] = field(default_factory=list)
    cascadeScenarios: list[CascadeStep] = field(default_factory=list)
    worstCaseBadDebtUsd: str = ""
    liquidationBotCompetition: str = ""
    oracleDependencies: list[str] = field(default_factory=list)
    mitigations: list[str] = field(default_factory=list)
    notes: str = ""


# ── Economic Modeling — Governance Attack Cost ────────────────────────


@dataclass
class GovernanceAttackVector:
    vectorId: str = ""
    description: str = ""
    requiredVotingPower: str = ""
    tokenAcquisitionCostUsd: str = ""
    flashLoanFeasible: bool = False
    briberyEstimateUsd: str = ""
    extractableValueUsd: str = ""
    netProfitUsd: str = ""
    timelock: str = ""
    feasibility: str = ""  # feasible | borderline | infeasible


@dataclass
class GovernanceAttackCostReport(_Artefact):
    protocol: str = ""
    governanceToken: str = ""
    totalSupply: str = ""
    quorumPercent: str = ""
    timelockSeconds: int = 0
    vectors: list[GovernanceAttackVector] = field(default_factory=list)
    cheapestAttackCostUsd: str = ""
    defenses: list[str] = field(default_factory=list)
    notes: str = ""
    #: Typed-model answers (6.14, #3872): ``governanceToken``, the "votes can
    #: execute?" Noul beside the keyword reading, and ``paramUnits``, the unit
    #: basis of each extracted parameter beside the magnitude guess. Absent
    #: when the model did not run.
    jev: dict = field(default_factory=dict)


# ── Economic Modeling — MEV Extraction Profitability ─────────────────


@dataclass
class MevOpportunity:
    opportunityId: str = ""
    mevType: str = ""  # sandwich | frontrun | backrun | jit | liquidation | arbitrage
    targetFunction: str = ""
    targetFile: str = ""
    estimatedProfitUsd: str = ""
    gasCostUsd: str = ""
    netProfitUsd: str = ""
    requiredCapitalUsd: str = ""
    frequency: str = ""  # per-block | per-tx | rare
    competitionLevel: str = ""  # low | medium | high
    artemisStrategy: str = ""  # reference Artemis collector/strategy pattern
    notes: str = ""


@dataclass
class MevExtractionReport(_Artefact):
    sandwichOpportunities: list[MevOpportunity] = field(default_factory=list)
    frontrunOpportunities: list[MevOpportunity] = field(default_factory=list)
    backrunOpportunities: list[MevOpportunity] = field(default_factory=list)
    liquidationOpportunities: list[MevOpportunity] = field(default_factory=list)
    totalEstimatedMevUsd: str = ""
    slippageProtectionGaps: list[str] = field(default_factory=list)
    sequencerRisk: bool = False
    mitigations: list[str] = field(default_factory=list)
    notes: str = ""


# ── Economic Modeling — Token Emission / Inflation Impact ────────────


@dataclass
class EmissionScheduleEntry:
    period: str = ""
    newTokens: str = ""
    inflationRatePercent: str = ""
    recipientRole: str = ""
    vestingCliff: str = ""
    vestingDuration: str = ""


@dataclass
class TokenInflationRisk:
    riskId: str = ""
    description: str = ""
    impactOnStakers: str = ""
    impactOnLPs: str = ""
    impactOnTreasury: str = ""
    severity: str = ""


@dataclass
class TokenEmissionReport(_Artefact):
    token: str = ""
    currentSupply: str = ""
    maxSupply: str = ""
    emissionSchedule: list[EmissionScheduleEntry] = field(default_factory=list)
    annualInflationPercent: str = ""
    dilutionRisks: list[TokenInflationRisk] = field(default_factory=list)
    rewardSustainability: str = ""  # sustainable | at-risk | unsustainable
    ponziFlags: list[str] = field(default_factory=list)
    notes: str = ""


# ── Economic Modeling — crytic/properties ERC Integration ────────────


@dataclass
class ErcPropertyResult:
    propertyId: str = ""
    ercStandard: str = ""  # ERC-20 | ERC-721 | ERC-4626
    description: str = ""
    status: str = ""  # passed | failed | not-applicable
    violationDetails: str = ""
    file: str = ""
    function: str = ""


@dataclass
class ErcPropertyHarness:
    ercStandard: str = ""
    contractName: str = ""
    harnessPath: str = ""
    fuzzer: str = ""  # echidna | medusa | foundry
    propertyCount: int = 0
    properties: list[ErcPropertyResult] = field(default_factory=list)


@dataclass
class ErcPropertiesReport(_Artefact):
    """Results from crytic/properties invariant fuzzing."""

    detectedStandards: list[str] = field(default_factory=list)
    harnesses: list[ErcPropertyHarness] = field(default_factory=list)
    failedProperties: list[ErcPropertyResult] = field(default_factory=list)
    passedCount: int = 0
    failedCount: int = 0
    notApplicableCount: int = 0
    notes: str = ""


# ── Economic Modeling — radCAD Simulation ────────────────────────────


@dataclass
class RadCadParameter:
    name: str = ""
    values: list[str] = field(default_factory=list)
    description: str = ""


@dataclass
class RadCadSimulationRun:
    runId: str = ""
    subset: int = 0
    run: int = 0
    timestep: int = 0
    parameters: dict = field(default_factory=dict)
    finalState: dict = field(default_factory=dict)
    invariantViolations: list[str] = field(default_factory=list)


@dataclass
class RadCadSimulationReport(_Artefact):
    """Output of radCAD-based economic parameter sweep simulation."""

    protocol: str = ""
    simulationScript: str = ""
    sweepParameters: list[RadCadParameter] = field(default_factory=list)
    monteCarloRuns: int = 0
    runs: list[RadCadSimulationRun] = field(default_factory=list)
    invariantViolationCount: int = 0
    criticalParameters: list[str] = field(default_factory=list)
    sensitivityNotes: str = ""
    notes: str = ""


@dataclass
class SinkSourceParameter:
    name: str = ""
    values: list[str] = field(default_factory=list)
    description: str = ""


@dataclass
class TokenSinkSourceReport(_Artefact):
    """6D.8 — higher-resolution token sink/source sweep via the gated cadCAD /
    TokenSPICE backends, complementing the deterministic 5D 22.11 runway model.

    Follows the 6D.7 radCAD posture: a runnable script per backend is always
    scaffolded; a backend is only *executed* (and a compact summary ingested)
    when it is importable, else the report stays scaffold-only — so a sandbox
    without cadCAD / TokenSPICE keeps the suite green."""

    protocol: str = ""
    sweepParameters: list[SinkSourceParameter] = field(default_factory=list)
    cadcadScript: str = ""
    tokenspiceScript: str = ""
    cadcadRan: bool = False
    tokenspiceRan: bool = False
    # ingested from a backend run (scaffold defaults when neither ran):
    scenarios: int = 0                # swept parameter scenarios
    insolventScenarios: int = 0       # scenarios where the reward pool is drained
    minRunwayPeriods: int = -1        # min pool-exhaustion horizon (-1 => sustainable)
    notes: str = ""


# ── Economic Modeling — Consolidated Report ───────────────────────────


@dataclass
class EconomicModelingReport(_Artefact):
    """Top-level artifact for Phase 6D economic modeling (economic-modeling.json)."""

    attackProfitability: AttackProfitabilityReport = field(
        default_factory=AttackProfitabilityReport
    )
    liquidationCascade: LiquidationCascadeReport = field(
        default_factory=LiquidationCascadeReport
    )
    governanceAttackCost: GovernanceAttackCostReport = field(
        default_factory=GovernanceAttackCostReport
    )
    mevExtraction: MevExtractionReport = field(default_factory=MevExtractionReport)
    tokenEmission: TokenEmissionReport = field(default_factory=TokenEmissionReport)
    ercProperties: ErcPropertiesReport = field(default_factory=ErcPropertiesReport)
    radCadSimulation: RadCadSimulationReport = field(
        default_factory=RadCadSimulationReport
    )
    tokenSinkSource: TokenSinkSourceReport = field(
        default_factory=TokenSinkSourceReport
    )
    #: What the attacker is assumed to hold: ``{"native": "10 ether", "tokens":
    #: {"0x…": "1e24"}}`` in raw units. A PoC may not ``deal`` itself more. Set
    #: by the auditor and kept across re-runs. (AUDIT-204)
    attackerCapital: dict = field(default_factory=dict)
    notes: str = ""


# ── monitoring.json (Phase 10) ──────────────────────────────────────────────

@dataclass
class Monitor:
    id: str = ""
    type: str = ""  # privileged-action | value-movement | oracle-deviation | invariant | failed-tx | upgrade
    tool: str = ""  # Forta | Tenderly | OZ Defender/Sentinel | custom-watcher | Chainlink
    trigger: str = ""
    threshold: str = ""
    severity: str = ""  # critical | high | medium | low
    owner: str = ""
    runbookLink: str = ""
    # Canonical finding identity for the finding this monitor guards, back-filled
    # from the closed ``findingTraceability`` (join monitor.id == TraceLink
    # .monitorRef). Lets a consumer key a monitor → its finding on a carried
    # field instead of reverse-scanning findingTraceability by hand. ``findingId``
    # is the report id (H-01); ``sourceId`` the original source id (F-001). Empty
    # when the monitor guards no traced finding. (#1284)
    findingId: str = ""
    sourceId: str = ""
    #: Typed-decision answers (row 10.1 severity, 10.2 importance, 10.3 event, 10.4 finding, 10.9 tier) beside the value they fed; absent
    #: without TYPESAFE_API_KEY, so a keyless artefact is unchanged. (#3883, #3884, #3903, #3885, #3892)
    jev: dict = field(default_factory=dict)


@dataclass
class MonitoringPlan:
    owner: str = ""
    onCallRotation: str = ""
    coverageSource: str = "remediation.operationalReadiness.monitoring"
    monitors: list[Monitor] = field(default_factory=list)
    #: Typed-decision answers (row 10.3 and 10.4: the events and findings not emitted, with their answers) beside the value they fed; absent
    #: without TYPESAFE_API_KEY, so a keyless artefact is unchanged. (#3903, #3885)
    jev: dict = field(default_factory=dict)


@dataclass
class IncidentResponse:
    pauseDrillDate: str = ""
    pauseTimeToExecuteSeconds: int = 0
    escalationTree: list[str] = field(default_factory=list)
    warRoomChannel: str = ""
    onChainResponsePlaybook: str = ""
    lastPostIncidentReview: str = ""
    # 10.1 — derived pause-path detection (does an on-chain emergency stop exist?)
    pausePathExists: bool = False
    pausePaths: list[str] = field(default_factory=list)
    responsePlaybooks: list[str] = field(default_factory=list)
    #: Typed-decision answers (row 10.5 pause coverage, 10.6 escalation class, 10.8 runbook applicability) beside the value they fed; absent
    #: without TYPESAFE_API_KEY, so a keyless artefact is unchanged. (#3886, #3888, #3891)
    jev: dict = field(default_factory=dict)


@dataclass
class DiffTrigger:
    # upgrade | new-deployment | param-change | dependency-bump | code-change
    trigger: str = ""
    action: str = ""  # re-scope | diff-aware-audit | full-reaudit | no-op
    reAuditPhase: str = ""


@dataclass
class ChangeDecision:
    """One change's re-audit decision in ``reaudit-delta.json``. (#3909)

    The p10 docs described a per-change classifier (no-op / diff-aware audit /
    re-scope) that did not exist: the only decision table was the static
    ``DiffTrigger`` list, every row ``re-scope``, so the answer was always the
    most expensive one and there was no field for a classifier to fill.
    ``reaudit_delta.classify_change`` writes this record by a deterministic rule;
    a reviewer (row 10.7) may override it with a reason.
    """

    change: str = ""
    #: upgrade | new-deployment | param-change | dependency-bump | code-change
    kind: str = ""
    #: no-op | diff-aware-audit | full-reaudit | re-scope
    action: str = ""
    #: The phase the re-audit re-enters ("" for no-op).
    reAuditPhase: str = ""
    reason: str = ""
    #: Typed-decision answers (row 10.7, the per-change action and re-entry phase) beside the value they fed; absent
    #: without TYPESAFE_API_KEY, so a keyless artefact is unchanged. (#3890)
    jev: dict = field(default_factory=dict)


@dataclass
class ReAuditWorkflow:
    name: str = ""
    trigger: str = ""  # watched-contract-change | schedule
    action: str = ""   # diff-aware-audit
    path: str = ""      # emitted CI workflow file, relative to repo
    watchedContracts: list[str] = field(default_factory=list)
    schedule: str = ""


@dataclass
class ContinuousAudit:
    watchedContracts: list[str] = field(default_factory=list)
    diffTriggers: list[DiffTrigger] = field(default_factory=list)
    reAuditWorkflow: ReAuditWorkflow = field(default_factory=ReAuditWorkflow)
    lastDiffReviewed: str = ""
    reAuditScope: str = ""


@dataclass
class PayoutTiers:
    critical: str = ""
    high: str = ""
    medium: str = ""
    low: str = ""


@dataclass
class TriageSLA:
    acknowledge: str = ""
    validate: str = ""
    payout: str = ""


@dataclass
class BugBounty:
    platform: str = ""  # Immunefi | HackerOne | self-hosted
    scope: list[str] = field(default_factory=list)
    payoutTiers: PayoutTiers = field(default_factory=PayoutTiers)
    triageSLA: TriageSLA = field(default_factory=TriageSLA)
    dedupSource: str = "report.json + remediation.json"
    submissionsTriaged: list[str] = field(default_factory=list)
    #: Typed-decision answers (row 10.13, the submission dedup ranking) beside the value they fed; absent
    #: without TYPESAFE_API_KEY, so a keyless artefact is unchanged. (#3898)
    jev: dict = field(default_factory=dict)


@dataclass
class InvariantCoverage:
    invariantId: str = ""
    description: str = ""
    bucket: str = ""  # accounting | authorization | lifecycle | economic
    # monitored | unmonitored | unmonitorable-offchain
    status: str = ""
    monitorId: str = ""
    reason: str = ""
    #: Typed-decision answers (row 10.2, observability and importance) beside the value they fed; absent
    #: without TYPESAFE_API_KEY, so a keyless artefact is unchanged. (#3884)
    jev: dict = field(default_factory=dict)


@dataclass
class InvariantCoverageMatrix:
    entries: list[InvariantCoverage] = field(default_factory=list)
    total: int = 0
    monitored: int = 0
    unmonitored: int = 0
    unmonitorableOffchain: int = 0


@dataclass
class MonitorScaffold:
    id: str = ""
    # forta-detector | defender-sentinel | invariant-watcher |
    # tenderly-alert | reaudit-ci
    type: str = ""
    tool: str = ""  # Forta | OZ Defender | Tenderly | custom-watcher | GitHub Actions
    path: str = ""  # emitted file, relative to repo
    description: str = ""
    sourceMonitorId: str = ""


# ── Unified coverage dashboard (#1296) ──────────────────────────────────
# Merges the siloed coverage signals the pipeline already produces —
# static-analysis (p3), manual-review lanes (p4), fuzz/invariant + mutation
# (p5) and post-deployment monitoring (p10) — into one per-contract
# "what did we actually check, and with what depth" matrix.

# Analysis tiers, in matrix column order.
COVERAGE_TIERS: tuple[str, ...] = (
    "staticAnalyzed",
    "manuallyReviewed",
    "fuzzed",
    "invariantTested",
    "mutationTested",
    "monitored",
)


@dataclass
class ContractCoverage:
    contract: str = ""
    staticAnalyzed: bool = False
    detectors: list[str] = field(default_factory=list)
    manuallyReviewed: bool = False
    reviewLanes: list[str] = field(default_factory=list)
    fuzzed: bool = False
    invariantTested: bool = False
    mutationTested: bool = False
    monitored: bool = False
    tiersCovered: int = 0
    missingTiers: list[str] = field(default_factory=list)
    # gap priority when not fully covered: "" | low | medium | high
    priority: str = ""


@dataclass
class CoverageTierTotals:
    staticAnalyzed: int = 0
    manuallyReviewed: int = 0
    fuzzed: int = 0
    invariantTested: int = 0
    mutationTested: int = 0
    monitored: int = 0


@dataclass
class CoverageInvariantSummary:
    total: int = 0
    machineCheckedCount: int = 0
    descriptiveOnlyCount: int = 0
    monitored: int = 0


@dataclass
class CoverageGap:
    contract: str = ""
    missingTiers: list[str] = field(default_factory=list)
    priority: str = ""  # low | medium | high
    note: str = ""


@dataclass
class CoverageDashboard(_Artefact):
    contracts: list[ContractCoverage] = field(default_factory=list)
    totalContracts: int = 0
    tiers: list[str] = field(default_factory=list)
    tierTotals: CoverageTierTotals = field(default_factory=CoverageTierTotals)
    detectorsRun: list[str] = field(default_factory=list)
    mutationScore: float | None = None
    invariants: CoverageInvariantSummary = field(
        default_factory=CoverageInvariantSummary,
    )
    fullyCovered: list[str] = field(default_factory=list)
    uncovered: list[str] = field(default_factory=list)
    gaps: list[CoverageGap] = field(default_factory=list)
    zeroCoverageFunctions: list[str] = field(default_factory=list)
    notes: str = ""


# ── the monitor-lowering track (analysis → runtime monitors, #3367) ─────────
#
# `monitor_dsl` (#2110) gave Phase 10 a complex-event-processing IR,
# `invariant_monitor` (#2115) lowers a p2 invariant to it, `exploit_monitor`
# (#2116) lowers a p6 exploit scenario to it, and `monitor_compile` (#2114)
# lowers the IR to a Forta / Defender / Tenderly config. All four were written,
# unit-tested and then imported by nothing, so an audit's own invariants and its
# own proven exploits could not become production monitors: 10A derived monitors
# from scratch, and the properties the audit actually proved stayed offline.
# These are the two artifacts that track now writes to.


@dataclass
class MonitorPattern:
    """One CEP pattern lowered from an audited property."""

    id: str = ""                                  # MON-INV-### | MON-EXP-###
    name: str = ""
    #: ``invariant`` (p2, #2115) or ``exploit-scenario`` (p6, #2116). The two
    #: producers share this artifact and each rewrites only its own origin, so
    #: running one never erases the other's patterns.
    origin: str = ""
    #: The upstream record this came from: an invariant id, a chain id or a
    #: validated-finding id. It is what ties a live monitor back to the audit.
    sourceId: str = ""
    severity: str = ""
    description: str = ""
    #: The pattern in canonical DSL text, e.g. ``Borrow -> Liquidate WHERE
    #: victim``. Human-readable next to the IR, and re-parseable.
    dsl: str = ""
    events: list[str] = field(default_factory=list)
    #: The CEP IR node (``monitor_dsl`` ``to_dict`` form), rehydrated by
    #: ``monitor_dsl.pattern_from_dict`` when the compiler reads it back.
    body: dict = field(default_factory=dict)
    provenance: dict = field(default_factory=dict)
    #: Typed-decision answers (row 10.10, the event and correlation key per step) beside the value they fed; absent
    #: without TYPESAFE_API_KEY, so a keyless artefact is unchanged. (#3893)
    jev: dict = field(default_factory=dict)


@dataclass
class UnloweredSource:
    """An upstream record that produced no monitor, and why.

    A property that cannot be watched at runtime is a coverage gap, so it is
    reported. Dropping it would make an unwatchable invariant indistinguishable
    from a watched one.
    """

    origin: str = ""
    sourceId: str = ""
    source: str = ""      # the invariant expression / scenario title
    reason: str = ""
    #: The typed answers that flagged an exploit step for the agent (10.10);
    #: absent without TYPESAFE_API_KEY. (#3893)
    jev: dict = field(default_factory=dict)


@dataclass
class LoweringSource:
    """Per-origin outcome, so one skipped upstream never hides the other."""

    origin: str = ""
    status: str = "run"   # run | skipped
    skippedReason: str = ""
    read: int = 0         # upstream records examined
    lowered: int = 0      # patterns produced
    unlowered: int = 0


@dataclass
class MonitorPatterns(_Artefact):
    """monitor-patterns.json — the CEP patterns derived from the audit (#3367).

    ``status`` is ``skipped`` only when NO origin produced anything, so "no
    invariant carried a checkable expression" can never read as "the protocol
    needs no monitors".
    """

    status: str = "run"   # run | skipped
    skippedReason: str = ""
    sources: list[LoweringSource] = field(default_factory=list)
    patterns: list[MonitorPattern] = field(default_factory=list)
    skipped: list[UnloweredSource] = field(default_factory=list)
    notes: str = ""


@dataclass
class CompiledMonitorConfig:
    """One pattern lowered to one backend's deployable configuration."""

    id: str = ""          # CMON-###
    patternId: str = ""   # joins MonitorPattern.id
    backend: str = ""     # forta | defender | tenderly
    name: str = ""
    origin: str = ""
    severity: str = ""
    #: True when the backend's credential env var is set in THIS environment.
    #: Generating the config never needs it; deploying does.
    deployable: bool = False
    #: Cross-event patterns are not expressible in any of the three backends'
    #: declarative trigger, so they ship a stateful handler skeleton beside the
    #: trigger config. Empty for a single-event pattern.
    handler: str = ""
    config: dict = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    provenance: dict = field(default_factory=dict)


@dataclass
class BackendDeployability:
    """Whether a backend could be deployed to from this environment."""

    backend: str = ""
    credentialEnv: str = ""
    configured: bool = False
    #: Set when ``credentialEnv`` is absent. The config is still written; only
    #: the deploy step no-ops, which is the ADR-001 degradation contract.
    skippedReason: str = ""


@dataclass
class CompiledMonitors(_Artefact):
    """compiled-monitors.json — the patterns as deployable backend configs (#3367)."""

    status: str = "run"   # run | skipped
    skippedReason: str = ""
    backends: list[str] = field(default_factory=list)
    patternsRead: int = 0
    statefulHandlers: int = 0
    monitors: list[CompiledMonitorConfig] = field(default_factory=list)
    #: Patterns no backend could be given, each with its reason.
    unlowered: list[UnloweredSource] = field(default_factory=list)
    deployability: list[BackendDeployability] = field(default_factory=list)
    notes: str = ""


@dataclass
class Monitoring(_Artefact):
    monitoringPlan: MonitoringPlan = field(default_factory=MonitoringPlan)
    incidentResponse: IncidentResponse = field(default_factory=IncidentResponse)
    continuousAudit: ContinuousAudit = field(default_factory=ContinuousAudit)
    bugBounty: BugBounty = field(default_factory=BugBounty)
    # 10.5 — invariant→monitor coverage matrix (which p2 invariants are watched)
    invariantCoverage: InvariantCoverageMatrix = field(
        default_factory=InvariantCoverageMatrix,
    )
    # 10B — emitted runnable monitoring scaffolds
    scaffolds: list[MonitorScaffold] = field(default_factory=list)
    # 10.5 — closed finding→PoC→invariant→monitor traceability (doc 8C.6): p10
    # resolves each report ``TraceLink.monitorRef`` (the invariant-description join
    # key p8 emits) through ``invariantCoverage`` to the live monitor id, so a
    # deployed monitor is linked back to the finding it guards. Empty when no
    # traced finding resolves to a live monitor. (#1286)
    findingTraceability: list[TraceLink] = field(default_factory=list)
    status: str = "monitoring-active"  # monitoring-active | incident-open | re-audit-triggered | decommissioned


# ── Typed-decision model record (Jev) — jev-decisions.json ─────────────────
# Every answer the typed-decision model gives is on the record, and the field it
# fed carries the decision id under a ``jev`` key, so a model-filled value is
# never indistinguishable from a heuristic one. ``validate`` checks every id
# resolves. Written by :func:`audit_core.jev.record_decisions`. (#3855)


@dataclass
class JevDecision:
    """One typed answer: the question, the answer, and what it fed."""

    #: ``JEV-<16 hex>``, deterministic over (state, question, consumer), so a
    #: re-run replaces its own record instead of duplicating it.
    id: str = ""
    phase: str = ""
    #: The question as asked (its instructions) and its name in the request.
    question: str = ""
    name: str = ""
    #: ``noul`` | ``choice`` | ``score``
    primitive: str = ""
    #: The Choice labels, or the Score rubric levels from the lowest.
    options: list[str] = field(default_factory=list)
    levels: list[str] = field(default_factory=list)
    #: The Noul probability, the Choice label, or the Score's expected level.
    answer: object = None
    #: The Noul probability, the chosen label's probability, or the most likely
    #: Score level's probability.
    probability: float = 0.0
    #: The full distribution: per label (Choice), per level (Score), or
    #: ``true``/``false`` (Noul).
    probabilities: dict = field(default_factory=dict)
    confidence: float = 0.0
    #: The model that served the answer, as the API reported it.
    modelVersion: str = ""
    #: sha256 over the redacted state that was sent.
    stateDigest: str = ""
    #: ``<artifact path>#<field path>`` the answer fed. Empty means nothing
    #: consumed it, which ``validate`` reports.
    consumer: str = ""


@dataclass
class JevDecisions(_Artefact):
    decisions: list[JevDecision] = field(default_factory=list)
    modelVersions: list[str] = field(default_factory=list)
