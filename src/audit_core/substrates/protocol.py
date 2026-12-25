"""``basanos.substrate-v1`` protocol interface, registry, and multi-substrate target profile.

Implements BASANOS-210:
- :class:`SubstrateId` enum covering all 5 verification substrates.
- :class:`SubstrateAdapter` ABC defining the ``basanos.substrate-v1`` contract.
- :class:`SubstrateRegistry` failing closed (:class:`UnknownSubstrateError`) on
  any unknown substrate ID.
- :class:`MultiSubstrateTargetProfile` and :func:`normalize_target_profile`
  validating legacy single-substrate EVM ``target-profile.json`` fixtures with
  zero migration while supporting polyglot multi-substrate repositories.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any, ClassVar

from audit_core.facts.schema import FactBundle

SUBSTRATE_PROTOCOL_VERSION = "basanos.substrate-v1"
TARGET_PROFILE_SCHEMA_V2 = "basanos.target-profile-v2"


class SubstrateId(StrEnum):
    """Canonical identifiers for ADR-0015 + ADR-0018 verification substrates."""

    EVM_PROTOCOL = "evm_protocol"
    SYSTEMS_NATIVE = "systems_native"
    APP_SERVICE = "app_service"
    INFRA_POLICY = "infra_policy"
    SUPPLY_CHAIN = "supply_chain"
    HW_RTL = "hw_rtl"


ALL_SUBSTRATE_IDS: tuple[SubstrateId, ...] = tuple(SubstrateId)


class UnknownSubstrateError(ValueError):
    """Raised fail-closed whenever an unknown substrate ID is requested or declared."""


def parse_substrate_id(value: str | SubstrateId) -> SubstrateId:
    """Parse *value* into a :class:`SubstrateId`, failing closed on unknown values."""
    if isinstance(value, SubstrateId):
        return value
    raw = str(value).strip()
    try:
        return SubstrateId(raw)
    except ValueError:
        valid = ", ".join(s.value for s in ALL_SUBSTRATE_IDS)
        raise UnknownSubstrateError(
            f"unknown substrate ID {value!r} (expected one of: {valid})"
        ) from None


@dataclass(frozen=True, slots=True)
class SubstrateDetection:
    """Detection verdict emitted by one :class:`SubstrateAdapter` in ``p0``."""

    substrate: SubstrateId
    detected: bool
    confidence: float = 0.0
    files: tuple[str, ...] = ()
    frameworks: tuple[str, ...] = ()
    signals: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "substrate": self.substrate.value,
            "detected": self.detected,
            "confidence": round(self.confidence, 4),
            "fileCount": len(self.files),
            "files": list(self.files),
            "frameworks": list(self.frameworks),
            "signals": dict(self.signals),
        }


class SubstrateAdapter(ABC):
    """Abstract base class implementing the ``basanos.substrate-v1`` protocol."""

    protocol_version: ClassVar[str] = SUBSTRATE_PROTOCOL_VERSION
    substrate_id: ClassVar[SubstrateId]
    display_name: ClassVar[str]
    extensions: ClassVar[tuple[str, ...]] = ()

    @abstractmethod
    def detect(
        self, repo: Path, scope: Mapping[str, Any] | None = None
    ) -> SubstrateDetection:
        """Inspect *repo* (and optional ``scope.json``) to decide if this substrate is active."""

    @abstractmethod
    def extract_facts(
        self, repo: Path, scope: Mapping[str, Any] | None = None
    ) -> FactBundle:
        """Extract ``basanos.facts-v1`` CPG facts for this substrate."""

    @abstractmethod
    def extract_skeleton(
        self, repo: Path, scope: Mapping[str, Any] | None = None
    ) -> dict[str, Any]:
        """Emit a body-less ``skeleton.json`` fragment for this substrate."""

    def applicable_tools(self, detection: SubstrateDetection) -> frozenset[str]:
        """Tools enabled by this substrate when *detection.detected* is True."""
        del detection
        return frozenset()


class SubstrateRegistry:
    """Registry of ``basanos.substrate-v1`` adapters. Fails closed on unknown IDs."""

    def __init__(self) -> None:
        self._adapters: dict[SubstrateId, SubstrateAdapter] = {}

    def register(self, adapter: SubstrateAdapter) -> None:
        if adapter.protocol_version != SUBSTRATE_PROTOCOL_VERSION:
            raise ValueError(
                f"adapter {type(adapter).__name__} declares protocol "
                f"{adapter.protocol_version!r}, expected {SUBSTRATE_PROTOCOL_VERSION!r}"
            )
        sid = parse_substrate_id(adapter.substrate_id)
        self._adapters[sid] = adapter

    def get(self, substrate_id: str | SubstrateId) -> SubstrateAdapter:
        sid = parse_substrate_id(substrate_id)
        if sid not in self._adapters:
            raise UnknownSubstrateError(f"substrate {sid.value!r} is not registered")
        return self._adapters[sid]

    def validate_ids(
        self, substrate_ids: Iterable[str | SubstrateId]
    ) -> tuple[SubstrateId, ...]:
        """Validate and deduplicate substrate IDs in stable order; fail closed on unknown."""
        out: list[SubstrateId] = []
        seen: set[SubstrateId] = set()
        for raw in substrate_ids:
            sid = parse_substrate_id(raw)
            if sid not in self._adapters:
                raise UnknownSubstrateError(f"substrate {sid.value!r} is not registered")
            if sid not in seen:
                seen.add(sid)
                out.append(sid)
        return tuple(out)

    def registered_ids(self) -> tuple[SubstrateId, ...]:
        return tuple(self._adapters.keys())

    def detect_all(
        self, repo: Path, scope: Mapping[str, Any] | None = None
    ) -> list[SubstrateDetection]:
        """Run detection for every registered substrate in canonical order."""
        return [adapter.detect(repo, scope) for adapter in self._adapters.values()]

    def extract_all_facts(
        self,
        repo: Path,
        substrates: Iterable[str | SubstrateId] | None = None,
        scope: Mapping[str, Any] | None = None,
    ) -> FactBundle:
        """Extract and merge ``basanos.facts-v1`` tables across active substrates."""
        if substrates is None:
            active = [d.substrate for d in self.detect_all(repo, scope) if d.detected]
        else:
            active = list(self.validate_ids(substrates))
        merged = FactBundle()
        for sid in active:
            merged = merged.merge(self.get(sid).extract_facts(repo, scope))
        merged.validate()
        return merged


@dataclass
class TargetProfileSignals:
    """Structured multi-substrate capability signals carried in ``target-profile.json``."""

    has_ledger_state_machine: bool | None = None
    unsafe_block_count: int | None = None
    multi_principal_storage_count: int | None = None
    coupled_feedback_dynamics: bool | None = None
    oracle_or_curve_present: bool | None = None
    has_clock_domain_crossings: bool | None = None
    has_crypto_datapath: bool | None = None
    pdk_nda_airgap: bool | None = None
    frameworks: list[str] = field(default_factory=list)
    compilers: list[str] = field(default_factory=list)
    languages: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any] | None) -> TargetProfileSignals:
        if not isinstance(raw, Mapping):
            return cls()

        def _opt_bool(key: str) -> bool | None:
            val = raw.get(key)
            return val if isinstance(val, bool) else None

        def _opt_int(key: str) -> int | None:
            val = raw.get(key)
            if isinstance(val, int) and not isinstance(val, bool):
                return val
            return None

        return cls(
            has_ledger_state_machine=_opt_bool("hasLedgerStateMachine"),
            unsafe_block_count=_opt_int("unsafeBlockCount"),
            multi_principal_storage_count=_opt_int("multiPrincipalStorageCount"),
            coupled_feedback_dynamics=_opt_bool("coupledFeedbackDynamics"),
            oracle_or_curve_present=_opt_bool("oracleOrCurvePresent"),
            has_clock_domain_crossings=_opt_bool("hasClockDomainCrossings"),
            has_crypto_datapath=_opt_bool("hasCryptoDatapath"),
            pdk_nda_airgap=_opt_bool("pdkNdaAirgap"),
            frameworks=[str(x) for x in (raw.get("frameworks") or []) if isinstance(x, str)],
            compilers=[str(x) for x in (raw.get("compilers") or []) if isinstance(x, str)],
            languages=[str(x) for x in (raw.get("languages") or []) if isinstance(x, str)],
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.has_ledger_state_machine is not None:
            out["hasLedgerStateMachine"] = self.has_ledger_state_machine
        if self.unsafe_block_count is not None:
            out["unsafeBlockCount"] = self.unsafe_block_count
        if self.multi_principal_storage_count is not None:
            out["multiPrincipalStorageCount"] = self.multi_principal_storage_count
        if self.coupled_feedback_dynamics is not None:
            out["coupledFeedbackDynamics"] = self.coupled_feedback_dynamics
        if self.oracle_or_curve_present is not None:
            out["oracleOrCurvePresent"] = self.oracle_or_curve_present
        if self.has_clock_domain_crossings is not None:
            out["hasClockDomainCrossings"] = self.has_clock_domain_crossings
        if self.has_crypto_datapath is not None:
            out["hasCryptoDatapath"] = self.has_crypto_datapath
        if self.pdk_nda_airgap is not None:
            out["pdkNdaAirgap"] = self.pdk_nda_airgap
        if self.frameworks:
            out["frameworks"] = list(self.frameworks)
        if self.compilers:
            out["compilers"] = list(self.compilers)
        if self.languages:
            out["languages"] = list(self.languages)
        return out


@dataclass
class MultiSubstrateTargetProfile:
    """Backward-compatible multi-substrate view of ``p0_scoping/target-profile.json``.

    Accepts existing single-substrate EVM ``target-profile.json`` fixtures with
    zero migration (inferring ``substrates=(SubstrateId.EVM_PROTOCOL,)`` while
    marking ``multi_substrate_declared=False``) and validates any explicitly
    declared ``substrates`` fail-closed against :class:`SubstrateId`.
    """

    substrates: tuple[SubstrateId, ...] = (SubstrateId.EVM_PROTOCOL,)
    protocol_type: str = ""
    priority_objectives: list[str] = field(default_factory=list)
    selection: dict[str, Any] = field(default_factory=dict)
    competitive_edge: list[str] = field(default_factory=list)
    coverage_limitation: str = ""
    notes: str = ""
    jev: dict[str, Any] = field(default_factory=dict)
    signals: TargetProfileSignals = field(default_factory=TargetProfileSignals)
    substrate_profiles: dict[str, dict[str, Any]] = field(default_factory=dict)
    schema_version: str = TARGET_PROFILE_SCHEMA_V2
    multi_substrate_declared: bool = False

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "protocolType": self.protocol_type,
            "priorityObjectives": list(self.priority_objectives),
            "selection": dict(self.selection),
            "competitiveEdge": list(self.competitive_edge),
            "coverageLimitation": self.coverage_limitation,
            "notes": self.notes,
        }
        if self.jev:
            out["jev"] = dict(self.jev)
        if self.multi_substrate_declared:
            out["schemaVersion"] = self.schema_version
            out["substrates"] = [s.value for s in self.substrates]
            sig = self.signals.to_dict()
            if sig:
                out["signals"] = sig
            if self.substrate_profiles:
                out["substrateProfiles"] = dict(self.substrate_profiles)
        return out


def normalize_target_profile(raw: Mapping[str, Any]) -> MultiSubstrateTargetProfile:
    """Validate and normalize a legacy or multi-substrate ``target-profile.json``.

    - Existing single-substrate EVM fixtures (no ``substrates`` key) validate
      with zero migration and default to ``(SubstrateId.EVM_PROTOCOL,)`` with
      ``multi_substrate_declared=False``.
    - Any explicit ``substrates`` list is validated fail-closed via
      :func:`parse_substrate_id`; unknown substrate IDs raise
      :class:`UnknownSubstrateError`.
    """
    if not isinstance(raw, Mapping):
        raise ValueError("target-profile.json must be a JSON object")

    has_explicit_substrates = "substrates" in raw
    has_explicit_signals = isinstance(raw.get("signals"), Mapping)
    has_v2_schema = raw.get("schemaVersion") == TARGET_PROFILE_SCHEMA_V2
    multi_declared = has_explicit_substrates or has_explicit_signals or has_v2_schema

    if has_explicit_substrates:
        raw_subs = raw.get("substrates")
        if not isinstance(raw_subs, list):
            raise ValueError("target-profile.json 'substrates' must be a list")
        parsed: list[SubstrateId] = []
        seen: set[SubstrateId] = set()
        for item in raw_subs:
            sid = parse_substrate_id(item)
            if sid not in seen:
                seen.add(sid)
                parsed.append(sid)
        substrates = tuple(parsed)
    else:
        substrates = (SubstrateId.EVM_PROTOCOL,)

    raw_profiles = raw.get("substrateProfiles")
    substrate_profiles: dict[str, dict[str, Any]] = {}
    if isinstance(raw_profiles, Mapping):
        for k, v in raw_profiles.items():
            sid = parse_substrate_id(k)
            if isinstance(v, Mapping):
                substrate_profiles[sid.value] = dict(v)

    selection = dict(raw["selection"]) if isinstance(raw.get("selection"), Mapping) else {}
    jev_data = dict(raw["jev"]) if isinstance(raw.get("jev"), Mapping) else {}

    return MultiSubstrateTargetProfile(
        substrates=substrates,
        protocol_type=str(raw.get("protocolType") or ""),
        priority_objectives=[
            str(x) for x in (raw.get("priorityObjectives") or [])
        ],
        selection=selection,
        competitive_edge=[str(x) for x in (raw.get("competitiveEdge") or [])],
        coverage_limitation=str(raw.get("coverageLimitation") or ""),
        notes=str(raw.get("notes") or ""),
        jev=jev_data,
        signals=TargetProfileSignals.from_dict(
            raw.get("signals") if isinstance(raw.get("signals"), Mapping) else None
        ),
        substrate_profiles=substrate_profiles,
        schema_version=str(raw.get("schemaVersion") or TARGET_PROFILE_SCHEMA_V2),
        multi_substrate_declared=multi_declared,
    )
