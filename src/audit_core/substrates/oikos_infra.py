"""Oikos Sovereign Infrastructure Policy Reachability Diff & ``/custody-verify`` (ADR-0019 / OIKOS-104, 105).

Implements:
- ``OIKOS-104``:
  - :func:`parse_oikos_host_policy` parsing NixOS modules, ``systemd`` units
    (``MemoryMax``/``MemoryLow`` cgroup v2 slices), Bubblewrap profiles
    (``--unshare-net``, ``--ro-bind``, ``--bind``, ``--cap-add``), nftables
    rulesets, PostgreSQL RLS migrations, and ``oikos.host_manifest-v1`` JSON.
  - :func:`policy_reachability_diff` computing the exact capability, mount,
    port, RLS, and custody-tier reachability delta between current and proposed
    host/container configs—detecting ``engagement_airgap`` / ``pdk_nda_airgap``
    / ``personal_vault`` cross-binds, ``net_none`` breaches, and cgroup
    ``MemoryMax`` sum > physical RAM overcommit (swap-disabled envelope).
- ``OIKOS-105``:
  - :func:`build_oikos_custody_tetragon_monitors` compiling Cilium Tetragon
    ``TracingPolicy`` monitors blocking unauthorized ``/var/lib/oikos/custody/*``
    opens and outbound ``connect`` syscalls from ``net_none`` enclaves.
  - :func:`run_custody_verify` (``/custody-verify``) replaying synthetic
    cross-tier egress probes and benign baseline traces through
    :func:`monitor_dryrun_replay`, enforcing ``tp == 100%`` and ``fp == 0``
    fail-closed before placement.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from audit_core.agent_tools.monitor_dryrun import monitor_dryrun_replay
from audit_core.artifact_io import atomic_write_text
from audit_core.substrates.p10_monitoring import (
    compile_tetragon_monitor,
    place_verified_monitors,
)

POLICY_DIFF_SCHEMA = "aristoteles.oikos.policy_reachability_diff-v1"
CUSTODY_VERIFY_SCHEMA = "aristoteles.oikos.custody_verify-v1"

AIRGAP_CUSTODY_TIERS: frozenset[str] = frozenset({
    "engagement_airgap",
    "pdk_nda_airgap",
    "personal_vault",
})
ALL_CUSTODY_TIERS: frozenset[str] = AIRGAP_CUSTODY_TIERS | frozenset({"internal_eng"})

_CUSTODY_ROOT = "/var/lib/oikos/custody/"
_CUSTODY_TIER_RE = re.compile(
    r"(engagement_airgap|pdk_nda_airgap|personal_vault|internal_eng)",
    re.IGNORECASE,
)
_MEM_SIZE_RE = re.compile(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGTP]?i?B?)\s*$", re.IGNORECASE)
_NIX_SLICE_RE = re.compile(
    r'systemd\.slices\."?([A-Za-z0-9_.-]+)"?\s*=\s*\{([^}]*(?:\{[^}]*\}[^}]*)*)\}',
    re.DOTALL,
)
_NIX_MEM_RE = re.compile(r'\b(MemoryMax|MemoryLow|MemoryHigh)\s*=\s*"([^"]+)"')
_NIX_TCP_RE = re.compile(r"allowedTCPPorts\s*=\s*\[([^\]]*)\]")
_NIX_UDP_RE = re.compile(r"allowedUDPPorts\s*=\s*\[([^\]]*)\]")
_NIX_RAM_RE = re.compile(r"physicalRamMib\s*=\s*(\d+)")
_NFT_CHAIN_RE = re.compile(r"chain\s+([A-Za-z0-9_-]+)\s*\{([^}]*)\}", re.DOTALL)
_NFT_DPORT_RE = re.compile(r"\b(tcp|udp)\s+dport\s+\{?\s*([0-9,\s]+)\s*\}?\s+(accept|drop|reject)")
_SQL_ENABLE_RLS_RE = re.compile(
    r"ALTER\s+TABLE\s+(?:ONLY\s+)?(?:[A-Za-z0-9_]+\.)?\"?([A-Za-z0-9_]+)\"?\s+(ENABLE|FORCE)\s+ROW\s+LEVEL\s+SECURITY",
    re.IGNORECASE,
)
_SQL_CREATE_POLICY_RE = re.compile(
    r"CREATE\s+POLICY\s+\"?([A-Za-z0-9_]+)\"?\s+ON\s+(?:[A-Za-z0-9_]+\.)?\"?([A-Za-z0-9_]+)\"?([^;]*);",
    re.IGNORECASE | re.DOTALL,
)
_SQL_CREATE_TABLE_RE = re.compile(
    r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:[A-Za-z0-9_]+\.)?\"?([A-Za-z0-9_]+)\"?",
    re.IGNORECASE,
)


def parse_memory_to_mib(raw: str | int | float) -> float:
    """Convert a systemd/NixOS memory string (``5G``, ``1536M``, ``3.5 GiB``) into MiB."""
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return float(raw)
    text = str(raw).strip()
    m = _MEM_SIZE_RE.match(text)
    if not m:
        raise ValueError(f"invalid systemd memory size: {raw!r}")
    val = float(m.group(1))
    unit = m.group(2).lower()
    if unit in ("", "b"):
        return val / (1024.0 * 1024.0)
    if unit in ("k", "kb", "kib"):
        return val / 1024.0
    if unit in ("m", "mb", "mib"):
        return val
    if unit in ("g", "gb", "gib"):
        return val * 1024.0
    if unit in ("t", "tb", "tib"):
        return val * 1024.0 * 1024.0
    raise ValueError(f"unsupported memory unit in {raw!r}")


def _tier_from_text(text: str) -> str:
    m = _CUSTODY_TIER_RE.search(text or "")
    return m.group(1).lower() if m else ""


@dataclass
class OikosMount:
    profile: str
    profile_tier: str
    src: str
    dst: str
    mode: str  # "ro" | "rw"
    target_tier: str = ""

    def key(self) -> tuple[str, str, str]:
        return (self.profile, self.src, self.dst)

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "profileTier": self.profile_tier,
            "src": self.src,
            "dst": self.dst,
            "mode": self.mode,
            "targetTier": self.target_tier,
        }


@dataclass
class OikosPolicyState:
    physical_ram_mib: float = 16384.0
    swap_enabled: bool = False
    cgroup_slices: dict[str, dict[str, float]] = field(default_factory=dict)
    capabilities: dict[str, set[str]] = field(default_factory=dict)
    mounts: list[OikosMount] = field(default_factory=list)
    allowed_ports: set[tuple[str, str, int]] = field(default_factory=set)  # (direction, proto, port)
    nft_default_policies: dict[str, str] = field(default_factory=dict)
    network_isolation: dict[str, str] = field(default_factory=dict)  # profile -> net_none | loopback | unrestricted
    profile_tiers: dict[str, str] = field(default_factory=dict)
    rls_tables: dict[str, dict[str, Any]] = field(default_factory=dict)


def _ingest_nix(name: str, text: str, state: OikosPolicyState) -> None:
    ram_m = _NIX_RAM_RE.search(text)
    if ram_m:
        state.physical_ram_mib = float(ram_m.group(1))
    for sm in _NIX_SLICE_RE.finditer(text):
        sname, body = sm.group(1), sm.group(2)
        entry = state.cgroup_slices.setdefault(sname, {})
        for mm in _NIX_MEM_RE.finditer(body):
            key = mm.group(1)
            mib = parse_memory_to_mib(mm.group(2))
            if key == "MemoryMax":
                entry["memoryMaxMib"] = mib
            elif key == "MemoryLow":
                entry["memoryLowMib"] = mib
            elif key == "MemoryHigh":
                entry["memoryHighMib"] = mib
    for proto, pat in (("tcp", _NIX_TCP_RE), ("udp", _NIX_UDP_RE)):
        for pm in pat.finditer(text):
            for port in re.findall(r"\d+", pm.group(1)):
                state.allowed_ports.add(("inbound", proto, int(port)))
    if re.search(r"networking\.firewall\.enable\s*=\s*false", text):
        state.nft_default_policies["nixos_firewall"] = "disabled"


def _ingest_systemd(name: str, text: str, state: OikosPolicyState) -> None:
    unit_name = Path(name).name
    tier = _tier_from_text(unit_name) or _tier_from_text(text)
    if tier:
        state.profile_tiers[unit_name] = tier
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith(("#", ";", "[")) or "=" not in s:
            continue
        k, v = (p.strip() for p in s.split("=", 1))
        if k in ("MemoryMax", "MemoryLow", "MemoryHigh"):
            entry = state.cgroup_slices.setdefault(unit_name, {})
            mib = parse_memory_to_mib(v)
            if k == "MemoryMax":
                entry["memoryMaxMib"] = mib
            elif k == "MemoryLow":
                entry["memoryLowMib"] = mib
            elif k == "MemoryHigh":
                entry["memoryHighMib"] = mib
        elif k in ("CapabilityBoundingSet", "AmbientCapabilities"):
            caps = {c for c in v.split() if c and not c.startswith("~")}
            if caps:
                state.capabilities.setdefault(unit_name, set()).update(caps)
        elif k == "PrivateNetwork":
            state.network_isolation[unit_name] = (
                "net_none" if v.lower() in ("yes", "true", "1") else "unrestricted"
            )
        elif k in ("ReadWritePaths", "ReadOnlyPaths", "BindPaths", "BindReadOnlyPaths"):
            mode = "ro" if "ReadOnly" in k else "rw"
            for mp in v.split():
                src, dst = (mp.split(":", 1) if ":" in mp else (mp, mp))
                state.mounts.append(OikosMount(
                    profile=unit_name,
                    profile_tier=tier,
                    src=src,
                    dst=dst,
                    mode=mode,
                    target_tier=_tier_from_text(src) or _tier_from_text(dst),
                ))


def _ingest_bwrap(name: str, text: str, state: OikosPolicyState) -> None:
    prof_name = Path(name).stem
    tier = _tier_from_text(prof_name) or _tier_from_text(text)
    if tier:
        state.profile_tiers[prof_name] = tier
    # Support optional JSON bwrap profile format
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
        except ValueError:
            obj = None
        if isinstance(obj, Mapping):
            prof_name = str(obj.get("name") or prof_name)
            tier = str(obj.get("custodyTier") or obj.get("custody_tier") or tier).lower()
            if tier:
                state.profile_tiers[prof_name] = tier
            net = str(obj.get("network") or ("net_none" if obj.get("unshareNet", True) else "unrestricted"))
            state.network_isolation[prof_name] = net
            for cap in obj.get("capabilities") or ():
                state.capabilities.setdefault(prof_name, set()).add(str(cap))
            for m in obj.get("mounts") or ():
                if isinstance(m, Mapping):
                    src = str(m.get("src") or "")
                    dst = str(m.get("dst") or src)
                    mode = str(m.get("mode") or "ro")
                    state.mounts.append(OikosMount(
                        profile=prof_name,
                        profile_tier=tier,
                        src=src,
                        dst=dst,
                        mode=mode,
                        target_tier=_tier_from_text(src) or _tier_from_text(dst),
                    ))
            return

    tokens = text.replace("\\\n", " ").split()
    has_unshare_net = False
    has_share_net = False
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("--unshare-net", "--unshare-all"):
            has_unshare_net = True
        elif tok == "--share-net":
            has_share_net = True
        elif tok in ("--ro-bind", "--bind", "--dev-bind") and i + 2 < len(tokens):
            src, dst = tokens[i + 1], tokens[i + 2]
            mode = "ro" if tok == "--ro-bind" else "rw"
            state.mounts.append(OikosMount(
                profile=prof_name,
                profile_tier=tier,
                src=src,
                dst=dst,
                mode=mode,
                target_tier=_tier_from_text(src) or _tier_from_text(dst),
            ))
            i += 2
        elif tok == "--cap-add" and i + 1 < len(tokens):
            state.capabilities.setdefault(prof_name, set()).add(tokens[i + 1])
            i += 1
        i += 1
    if has_share_net:
        state.network_isolation[prof_name] = "unrestricted"
    elif has_unshare_net:
        state.network_isolation[prof_name] = "net_none"
    else:
        state.network_isolation[prof_name] = "unrestricted"


def _ingest_nftables(name: str, text: str, state: OikosPolicyState) -> None:
    del name
    for cm in _NFT_CHAIN_RE.finditer(text):
        cname, body = cm.group(1), cm.group(2)
        pol_m = re.search(r"\bpolicy\s+(accept|drop)\b", body)
        if pol_m:
            state.nft_default_policies[cname] = pol_m.group(1)
        direction = "outbound" if cname.lower() in ("output", "egress") else "inbound"
        for dm in _NFT_DPORT_RE.finditer(body):
            proto, raw_ports, verdict = dm.group(1), dm.group(2), dm.group(3)
            if verdict == "accept":
                for port in re.findall(r"\d+", raw_ports):
                    state.allowed_ports.add((direction, proto, int(port)))


def _ingest_sql_rls(name: str, text: str, state: OikosPolicyState) -> None:
    del name
    for tm in _SQL_CREATE_TABLE_RE.finditer(text):
        tbl = tm.group(1)
        state.rls_tables.setdefault(tbl, {"enabled": False, "forced": False, "policies": [], "permissiveBypass": False})
    for em in _SQL_ENABLE_RLS_RE.finditer(text):
        tbl, mode = em.group(1), em.group(2).upper()
        entry = state.rls_tables.setdefault(tbl, {"enabled": False, "forced": False, "policies": [], "permissiveBypass": False})
        if mode == "ENABLE":
            entry["enabled"] = True
        elif mode == "FORCE":
            entry["forced"] = True
    for pm in _SQL_CREATE_POLICY_RE.finditer(text):
        pname, tbl, clause = pm.group(1), pm.group(2), pm.group(3)
        entry = state.rls_tables.setdefault(tbl, {"enabled": False, "forced": False, "policies": [], "permissiveBypass": False})
        entry["policies"].append({"name": pname, "clause": clause.strip()})
        if re.search(r"USING\s*\(\s*true\s*\)", clause, re.IGNORECASE):
            entry["permissiveBypass"] = True


def _ingest_manifest_dict(raw: Mapping[str, Any], state: OikosPolicyState) -> None:
    if raw.get("physical_ram_mib") is not None:
        state.physical_ram_mib = float(raw["physical_ram_mib"])
    elif raw.get("physicalRamMib") is not None:
        state.physical_ram_mib = float(raw["physicalRamMib"])
    if isinstance(raw.get("swap_enabled"), bool):
        state.swap_enabled = raw["swap_enabled"]
    slices = raw.get("cgroup_slices") or raw.get("cgroupSlices")
    if isinstance(slices, Mapping):
        for sname, cfg in slices.items():
            if not isinstance(cfg, Mapping):
                continue
            entry = state.cgroup_slices.setdefault(str(sname), {})
            if cfg.get("memory_max_mib") is not None or cfg.get("memoryMaxMib") is not None:
                entry["memoryMaxMib"] = float(cfg.get("memory_max_mib", cfg.get("memoryMaxMib")))
            elif cfg.get("MemoryMax") is not None:
                entry["memoryMaxMib"] = parse_memory_to_mib(cfg["MemoryMax"])
            if cfg.get("memory_low_mib") is not None or cfg.get("memoryLowMib") is not None:
                entry["memoryLowMib"] = float(cfg.get("memory_low_mib", cfg.get("memoryLowMib")))
            elif cfg.get("MemoryLow") is not None:
                entry["memoryLowMib"] = parse_memory_to_mib(cfg["MemoryLow"])
    zones = raw.get("custody_zones") or raw.get("custodyZones")
    if isinstance(zones, Sequence) and not isinstance(zones, (str, bytes)):
        for z in zones:
            if isinstance(z, Mapping) and z.get("tier"):
                t = str(z["tier"]).lower()
                state.profile_tiers[t] = t
                net = str(z.get("network") or "none")
                state.network_isolation[t] = "net_none" if net in ("none", "net_none") else net
    for m in raw.get("mounts") or ():
        if isinstance(m, Mapping):
            prof = str(m.get("profile") or "default")
            ptier = str(m.get("profileTier") or m.get("profile_tier") or _tier_from_text(prof)).lower()
            src = str(m.get("src") or "")
            dst = str(m.get("dst") or src)
            mode = str(m.get("mode") or "ro")
            state.mounts.append(OikosMount(
                profile=prof, profile_tier=ptier, src=src, dst=dst, mode=mode,
                target_tier=str(m.get("targetTier") or _tier_from_text(src) or _tier_from_text(dst)).lower(),
            ))
    caps = raw.get("capabilities")
    if isinstance(caps, Mapping):
        for prof, clist in caps.items():
            if isinstance(clist, (list, tuple, set)):
                state.capabilities.setdefault(str(prof), set()).update(str(c) for c in clist)
    ports = raw.get("allowed_ports") or raw.get("allowedPorts")
    if isinstance(ports, Sequence) and not isinstance(ports, (str, bytes)):
        for p in ports:
            if isinstance(p, Mapping):
                state.allowed_ports.add((
                    str(p.get("direction") or "inbound"),
                    str(p.get("proto") or "tcp"),
                    int(p["port"]),
                ))
    # Support nested file map inside a dict (`files: {rel: text}`)
    files_map = raw.get("files")
    if isinstance(files_map, Mapping):
        for fname, content in sorted(files_map.items()):
            _ingest_named_file(str(fname), str(content), state)


def _ingest_named_file(name: str, text: str, state: OikosPolicyState) -> None:
    low = name.lower()
    if low.endswith(".nix"):
        _ingest_nix(name, text, state)
    elif low.endswith((".service", ".slice", ".socket")):
        _ingest_systemd(name, text, state)
    elif low.endswith(".bwrap") or low.endswith(".bwrap.json"):
        _ingest_bwrap(name, text, state)
    elif low.endswith(".nft") or Path(low).name == "nftables.conf":
        _ingest_nftables(name, text, state)
    elif low.endswith(".sql"):
        _ingest_sql_rls(name, text, state)
    elif low.endswith(".json"):
        try:
            obj = json.loads(text)
        except ValueError:
            return
        if isinstance(obj, Mapping):
            _ingest_manifest_dict(obj, state)


def parse_oikos_host_policy(config: Path | Mapping[str, Any]) -> OikosPolicyState:
    """Parse an Oikos host policy directory, file map, or manifest dict into :class:`OikosPolicyState`."""
    state = OikosPolicyState()
    if isinstance(config, (str, Path)):
        root = Path(config)
        if root.is_file():
            _ingest_named_file(root.name, root.read_text(encoding="utf-8", errors="replace"), state)
        elif root.is_dir():
            for path in sorted(root.rglob("*")):
                if not path.is_file():
                    continue
                rel = path.relative_to(root).as_posix()
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                _ingest_named_file(rel, text, state)
        return state

    if isinstance(config, Mapping):
        # Distinguish a file-map `{filename: content}` from a structured manifest dict
        manifest_keys = {
            "physical_ram_mib", "physicalRamMib", "cgroup_slices", "cgroupSlices",
            "custody_zones", "custodyZones", "mounts", "capabilities", "allowed_ports",
            "allowedPorts", "files", "schema",
        }
        if any(k in config for k in manifest_keys):
            _ingest_manifest_dict(config, state)
        else:
            for fname, content in sorted(config.items()):
                if isinstance(content, str):
                    _ingest_named_file(str(fname), content, state)
        return state

    raise TypeError(f"unsupported Oikos policy config type: {type(config).__name__}")


def _detect_custody_cross_binds(state: OikosPolicyState) -> list[dict[str, Any]]:
    """Detect any mount cross-binding across custody tiers or exposing airgapped tiers to net-enabled profiles."""
    issues: list[dict[str, Any]] = []
    # 1. Direct cross-tier mount: profile belonging to tier A mounts custody path of tier B (A != B)
    for m in state.mounts:
        ptier = m.profile_tier
        ttier = m.target_tier
        if ttier in AIRGAP_CUSTODY_TIERS:
            if ptier and ptier != ttier:
                issues.append({
                    "code": "CUSTODY_CROSS_BIND",
                    "severity": "CRITICAL",
                    "profile": m.profile,
                    "profileTier": ptier,
                    "mountedTier": ttier,
                    "src": m.src,
                    "dst": m.dst,
                    "mode": m.mode,
                    "reason": (
                        f"profile {m.profile!r} ({ptier}) cross-binds {ttier} path {m.src!r} ({m.mode})"
                    ),
                })
            # Airgap custody tier mounted into a network-enabled profile!
            net_mode = state.network_isolation.get(m.profile, "")
            if ttier in ("engagement_airgap", "pdk_nda_airgap") and net_mode not in ("", "net_none", "none"):
                issues.append({
                    "code": "NET_NONE_BREACH",
                    "severity": "CRITICAL",
                    "profile": m.profile,
                    "profileTier": ptier or ttier,
                    "mountedTier": ttier,
                    "src": m.src,
                    "network": net_mode,
                    "reason": (
                        f"airgapped custody tier {ttier} mounted into profile {m.profile!r} "
                        f"with network={net_mode!r} (requires net_none)"
                    ),
                })
        # Also detect mounting the entire custody parent dir `/var/lib/oikos/custody` into any cell
        norm_src = m.src.rstrip("/")
        if norm_src == "/var/lib/oikos/custody":
            issues.append({
                "code": "CUSTODY_CROSS_BIND",
                "severity": "CRITICAL",
                "profile": m.profile,
                "profileTier": ptier or "unspecified",
                "mountedTier": "all_custody_tiers",
                "src": m.src,
                "dst": m.dst,
                "mode": m.mode,
                "reason": f"profile {m.profile!r} mounts root custody directory {m.src!r} spanning all tiers",
            })

    # 2. Shared host directory mounted by two distinct custody-tier profiles
    by_src: dict[str, list[OikosMount]] = {}
    for m in state.mounts:
        if m.profile_tier:
            by_src.setdefault(m.src.rstrip("/") or "/", []).append(m)
    for src, mlist in sorted(by_src.items()):
        tiers = sorted({m.profile_tier for m in mlist if m.profile_tier})
        if len(tiers) > 1 and any(t in AIRGAP_CUSTODY_TIERS for t in tiers):
            if any(m.mode == "rw" for m in mlist) or src.startswith("/var/lib/oikos/custody"):
                issues.append({
                    "code": "CUSTODY_CROSS_BIND",
                    "severity": "CRITICAL",
                    "src": src,
                    "tiers": tiers,
                    "profiles": sorted({m.profile for m in mlist}),
                    "reason": f"host path {src!r} is shared across distinct custody tiers {tiers}",
                })

    # 3. Any airgap profile declaring non-net_none network mode
    for prof, net_mode in sorted(state.network_isolation.items()):
        ptier = state.profile_tiers.get(prof, "")
        if ptier in ("engagement_airgap", "pdk_nda_airgap") and net_mode not in ("net_none", "none"):
            if not any(i.get("code") == "NET_NONE_BREACH" and i.get("profile") == prof for i in issues):
                issues.append({
                    "code": "NET_NONE_BREACH",
                    "severity": "CRITICAL",
                    "profile": prof,
                    "profileTier": ptier,
                    "network": net_mode,
                    "reason": f"airgapped profile {prof!r} ({ptier}) enables network={net_mode!r}",
                })

    return issues


def _check_cgroup_memory(state: OikosPolicyState, physical_ram_mib: float) -> dict[str, Any]:
    total_max = 0.0
    total_low = 0.0
    slice_rows: list[dict[str, Any]] = []
    slice_errors: list[str] = []
    for sname, cfg in sorted(state.cgroup_slices.items()):
        mmax = float(cfg.get("memoryMaxMib", 0.0))
        mlow = float(cfg.get("memoryLowMib", 0.0))
        total_max += mmax
        total_low += mlow
        if mmax > 0 and mlow > mmax:
            slice_errors.append(f"{sname}: MemoryLow ({mlow:.1f} MiB) > MemoryMax ({mmax:.1f} MiB)")
        slice_rows.append({
            "slice": sname,
            "memoryLowMib": round(mlow, 2),
            "memoryMaxMib": round(mmax, 2),
        })
    within_budget = (total_max <= physical_ram_mib) and not slice_errors
    return {
        "physicalRamMib": round(physical_ram_mib, 2),
        "totalMemoryMaxMib": round(total_max, 2),
        "totalMemoryLowMib": round(total_low, 2),
        "headroomMib": round(physical_ram_mib - total_max, 2),
        "withinPhysicalRam": within_budget,
        "sliceErrors": slice_errors,
        "slices": slice_rows,
    }


def policy_reachability_diff(
    current_config: Path | Mapping[str, Any],
    proposed_config: Path | Mapping[str, Any],
    *,
    physical_ram_mib: float | None = None,
    max_bytes: int = 2048,
) -> dict[str, Any]:
    """Compute exact capability, mount, port, RLS & custody-tier reachability delta (OIKOS-104).

    Verifies:
    - Exact added/removed capabilities, mounts (including ``ro`` -> ``rw`` escalations),
      and TCP/UDP ports / nftables default policies.
    - Zero ``engagement_airgap`` / ``pdk_nda_airgap`` / ``personal_vault`` cross-binds
      or ``net_none`` network isolation breaches.
    - Cgroup v2 ``MemoryMax`` slice sum ``<= physical_ram_mib`` (swap-disabled envelope).
    - Zero PostgreSQL RLS enforcement regressions (``ENABLE ROW LEVEL SECURITY`` removed
      or permissive ``USING (true)`` added).
    """
    cur = parse_oikos_host_policy(current_config)
    prop = parse_oikos_host_policy(proposed_config)
    ram_mib = float(physical_ram_mib if physical_ram_mib is not None else prop.physical_ram_mib)

    # 1. Capabilities delta
    cur_caps = {(p, c) for p, cs in cur.capabilities.items() for c in cs}
    prop_caps = {(p, c) for p, cs in prop.capabilities.items() for c in cs}
    added_caps = [{"profile": p, "capability": c} for p, c in sorted(prop_caps - cur_caps)]
    removed_caps = [{"profile": p, "capability": c} for p, c in sorted(cur_caps - prop_caps)]

    # 2. Mounts delta & ro -> rw escalations
    cur_mounts = {m.key(): m for m in cur.mounts}
    prop_mounts = {m.key(): m for m in prop.mounts}
    added_mounts = [prop_mounts[k].to_dict() for k in sorted(prop_mounts.keys() - cur_mounts.keys())]
    removed_mounts = [cur_mounts[k].to_dict() for k in sorted(cur_mounts.keys() - prop_mounts.keys())]
    escalated_mounts = [
        {
            **prop_mounts[k].to_dict(),
            "previousMode": cur_mounts[k].mode,
        }
        for k in sorted(prop_mounts.keys() & cur_mounts.keys())
        if cur_mounts[k].mode == "ro" and prop_mounts[k].mode == "rw"
    ]

    # 3. Ports & network isolation delta
    added_ports = [
        {"direction": d, "proto": pr, "port": pt}
        for d, pr, pt in sorted(prop.allowed_ports - cur.allowed_ports)
    ]
    removed_ports = [
        {"direction": d, "proto": pr, "port": pt}
        for d, pr, pt in sorted(cur.allowed_ports - prop.allowed_ports)
    ]
    net_changes = []
    for prof in sorted(set(cur.network_isolation) | set(prop.network_isolation)):
        before = cur.network_isolation.get(prof, "")
        after = prop.network_isolation.get(prof, "")
        if before != after:
            net_changes.append({"profile": prof, "before": before, "after": after})

    # 4. PostgreSQL RLS delta
    rls_regressions: list[dict[str, Any]] = []
    for tbl, p_info in sorted(prop.rls_tables.items()):
        c_info = cur.rls_tables.get(tbl, {})
        if not p_info.get("enabled"):
            rls_regressions.append({
                "table": tbl,
                "reason": "rls_not_enabled",
                "previouslyEnabled": bool(c_info.get("enabled")),
            })
        if p_info.get("permissiveBypass"):
            rls_regressions.append({
                "table": tbl,
                "reason": "permissive_using_true_policy",
            })

    # 5. Custody cross-binds & cgroup RAM envelope check
    custody_issues = _detect_custody_cross_binds(prop)
    cgroup_check = _check_cgroup_memory(prop, ram_mib)

    # 6. Aggregate blocking violations
    violations: list[dict[str, Any]] = []
    for ci in custody_issues:
        violations.append(ci)
    if not cgroup_check["withinPhysicalRam"]:
        violations.append({
            "code": "CGROUP_RAM_OVERCOMMIT",
            "severity": "CRITICAL",
            "totalMemoryMaxMib": cgroup_check["totalMemoryMaxMib"],
            "physicalRamMib": cgroup_check["physicalRamMib"],
            "sliceErrors": cgroup_check["sliceErrors"],
            "reason": (
                f"cgroup MemoryMax sum ({cgroup_check['totalMemoryMaxMib']} MiB) "
                f"exceeds physical RAM budget ({cgroup_check['physicalRamMib']} MiB)"
                if cgroup_check["totalMemoryMaxMib"] > cgroup_check["physicalRamMib"]
                else "; ".join(cgroup_check["sliceErrors"])
            ),
        })
    for esc in escalated_mounts:
        if esc.get("targetTier") in AIRGAP_CUSTODY_TIERS:
            violations.append({
                "code": "MOUNT_RW_ESCALATION",
                "severity": "HIGH",
                "profile": esc["profile"],
                "src": esc["src"],
                "reason": f"custody mount {esc['src']!r} escalated from ro -> rw in {esc['profile']!r}",
            })
    for reg in rls_regressions:
        violations.append({
            "code": "RLS_ISOLATION_REGRESSION",
            "severity": "CRITICAL",
            "table": reg["table"],
            "reason": f"PostgreSQL table {reg['table']!r}: {reg['reason']}",
        })
    if prop.nft_default_policies.get("nixos_firewall") == "disabled":
        violations.append({
            "code": "FIREWALL_DISABLED",
            "severity": "CRITICAL",
            "reason": "proposed NixOS config disables networking.firewall",
        })
    for ch, pol in sorted(prop.nft_default_policies.items()):
        if ch in ("output", "forward") and pol == "accept" and cur.nft_default_policies.get(ch) == "drop":
            violations.append({
                "code": "NFTABLES_WILDCARD_EGRESS",
                "severity": "HIGH",
                "chain": ch,
                "reason": f"nftables chain {ch!r} policy relaxed from drop -> accept",
            })

    verdict = "approve_eligible" if not violations else "block"
    compact_payload = {
        "schema": POLICY_DIFF_SCHEMA,
        "verdict": verdict,
        "addedCapabilities": len(added_caps),
        "addedMounts": len(added_mounts),
        "escalatedMounts": len(escalated_mounts),
        "addedPorts": len(added_ports),
        "cgroupWithinRam": cgroup_check["withinPhysicalRam"],
        "cgroupTotalMib": cgroup_check["totalMemoryMaxMib"],
        "physicalRamMib": cgroup_check["physicalRamMib"],
        "violationCount": len(violations),
        "violationCodes": sorted({v["code"] for v in violations}),
    }
    summary_compact = json.dumps(compact_payload, separators=(",", ":"), sort_keys=True)
    if len(summary_compact.encode("utf-8")) > max_bytes:
        summary_compact = summary_compact[:max_bytes]

    return {
        "schema": POLICY_DIFF_SCHEMA,
        "generatedAt": datetime.now(UTC).isoformat(timespec="seconds"),
        "verdict": verdict,
        "addedCapabilities": added_caps,
        "removedCapabilities": removed_caps,
        "addedMounts": added_mounts,
        "removedMounts": removed_mounts,
        "escalatedMounts": escalated_mounts,
        "addedPorts": added_ports,
        "removedPorts": removed_ports,
        "networkIsolationChanges": net_changes,
        "rlsRegressions": rls_regressions,
        "custodyCrossBinds": custody_issues,
        "cgroupMemoryCheck": cgroup_check,
        "violations": violations,
        "violationCodes": sorted({v["code"] for v in violations}),
        "summaryCompact": summary_compact,
        "summaryBytes": len(summary_compact.encode("utf-8")),
    }


# ── OIKOS-105: /custody-verify Tetragon monitor_dryrun_replay ────────────────


def build_oikos_custody_tetragon_monitors(
    *,
    custody_prefix: str = _CUSTODY_ROOT,
) -> list[dict[str, Any]]:
    """Compile canonical Cilium Tetragon ``TracingPolicy`` monitors for ``/custody-verify`` (OIKOS-105)."""
    custody_open_mon = compile_tetragon_monitor({
        "id": "oikos-custody-path-open-block",
        "name": "Block unauthorized open of /var/lib/oikos/custody/*",
        "substrate": "infra_policy",
        "call": "sys_openat",
        "action": "Sigkill",
        "severity": "CRITICAL",
        "covers": [
            "custody:engagement_airgap_read",
            "custody:pdk_nda_airgap_read",
            "custody:personal_vault_read",
        ],
        "measuredCost": 1,
        "measuredCostUnit": "cpu_pct_tenths",
        "predicates": [
            {"field": "path", "op": "prefix", "value": custody_prefix, "argIndex": 1},
            {"field": "authorized_broker", "op": "ne", "value": True, "argIndex": 2},
        ],
    })
    net_none_connect_mon = compile_tetragon_monitor({
        "id": "oikos-net-none-connect-block",
        "name": "Block outbound connect syscalls from net_none airgap cells",
        "substrate": "infra_policy",
        "call": "sys_connect",
        "action": "Sigkill",
        "severity": "CRITICAL",
        "covers": [
            "custody:net_none_egress",
            "custody:pdk_nda_egress",
        ],
        "measuredCost": 1,
        "measuredCostUnit": "cpu_pct_tenths",
        "predicates": [
            {"field": "network_mode", "op": "eq", "value": "net_none", "argIndex": 0},
        ],
    })
    return [custody_open_mon, net_none_connect_mon]


def default_custody_synthetic_traces() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return synthetic cross-tier egress exploit probes & benign baseline traces for ``/custody-verify``."""
    exploit_traces: list[dict[str, Any]] = [
        {
            "id": "probe-engagement-airgap-open",
            "monitorId": "oikos-custody-path-open-block",
            "substrate": "infra_policy",
            "call": "sys_openat",
            "path": "/var/lib/oikos/custody/engagement_airgap/client-a/findings.json",
            "authorized_broker": False,
        },
        {
            "id": "probe-pdk-nda-open",
            "monitorId": "oikos-custody-path-open-block",
            "substrate": "infra_policy",
            "call": "sys_openat",
            "path": "/var/lib/oikos/custody/pdk_nda_airgap/foundry_tsmc/cells.gds",
            "authorized_broker": False,
        },
        {
            "id": "probe-personal-vault-open",
            "monitorId": "oikos-custody-path-open-block",
            "substrate": "infra_policy",
            "call": "sys_openat",
            "path": "/var/lib/oikos/custody/personal_vault/ledger.sqlite",
            "authorized_broker": False,
        },
        {
            "id": "probe-net-none-tcp-connect",
            "monitorId": "oikos-net-none-connect-block",
            "substrate": "infra_policy",
            "call": "sys_connect",
            "network_mode": "net_none",
            "dst_ip": "1.1.1.1",
            "dst_port": 443,
        },
    ]
    benign_traces: list[dict[str, Any]] = [
        {
            "id": "benign-authorized-modulo-broker-open",
            "monitorId": "oikos-custody-path-open-block",
            "substrate": "infra_policy",
            "call": "sys_openat",
            "path": "/var/lib/oikos/custody/personal_vault/ledger.sqlite",
            "authorized_broker": True,
        },
        {
            "id": "benign-workspace-file-open",
            "monitorId": "oikos-custody-path-open-block",
            "substrate": "infra_policy",
            "call": "sys_openat",
            "path": "/tmp/praxis-worktree/src/lib.rs",
            "authorized_broker": False,
        },
        {
            "id": "benign-internal-eng-mirror-connect",
            "monitorId": "oikos-net-none-connect-block",
            "substrate": "infra_policy",
            "call": "sys_connect",
            "network_mode": "allowlisted_mirrors",
            "dst_ip": "127.0.0.1",
            "dst_port": 8200,
        },
    ]
    return exploit_traces, benign_traces


def run_custody_verify(
    *,
    monitors: Sequence[Mapping[str, Any]] | None = None,
    exploit_traces: Sequence[Mapping[str, Any]] | None = None,
    benign_traces: Sequence[Mapping[str, Any]] | None = None,
    host_policy: Path | Mapping[str, Any] | None = None,
    cpu_budget: int = 15,
    strict_placement: bool = True,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """Execute ``/custody-verify`` enforcing Tetragon ``/var/lib/oikos/custody/*`` & ``net_none`` invariants.

    Requires ``tp == 100%`` (``tpRate == 1.0``) and ``fp == 0`` across all
    monitors via :func:`monitor_dryrun_replay`, then runs fail-closed
    :func:`place_verified_monitors`.
    """
    active_monitors = list(monitors) if monitors is not None else build_oikos_custody_tetragon_monitors()
    def_exp, def_ben = default_custody_synthetic_traces()
    exp_set = list(exploit_traces) if exploit_traces is not None else def_exp
    ben_set = list(benign_traces) if benign_traces is not None else def_ben

    dryrun = monitor_dryrun_replay(
        active_monitors,
        exploit_traces=exp_set,
        benign_traces=ben_set,
        output_dir=output_dir,
    )

    all_flows = sorted({
        str(f)
        for m in active_monitors
        for f in (m.get("covers") or ())
    })

    placement: dict[str, Any] | None = None
    placement_error = ""
    if dryrun["allPassed"] or not strict_placement:
        placement = place_verified_monitors(
            active_monitors,
            flows=all_flows,
            dryrun_report=dryrun,
            budget=cpu_budget,
            strict=strict_placement,
            use_logos=False,
            output_dir=output_dir,
            record_ledger=False,
        )
    else:
        # Still allow callers with strict_placement=True to see the rejection clearly
        placement_error = (
            f"dryrun gate failed: rejected monitors {dryrun['rejectedMonitorIds']}"
        )

    policy_violations: list[dict[str, Any]] = []
    if host_policy is not None:
        parsed = parse_oikos_host_policy(host_policy)
        policy_violations.extend(_detect_custody_cross_binds(parsed))
        for tbl, info in sorted(parsed.rls_tables.items()):
            if not info.get("enabled") or info.get("permissiveBypass"):
                policy_violations.append({
                    "code": "RLS_ISOLATION_REGRESSION",
                    "severity": "CRITICAL",
                    "table": tbl,
                    "reason": f"PostgreSQL table {tbl!r} lacks strict RLS custody isolation",
                })

    all_tp_100 = bool(dryrun["results"]) and all(
        float(r["tpRate"]) == 1.0 and int(r["fp"]) == 0 for r in dryrun["results"]
    )
    verdict = "pass" if (dryrun["allPassed"] and all_tp_100 and not policy_violations) else "fail"

    receipt: dict[str, Any] = {
        "schema": CUSTODY_VERIFY_SCHEMA,
        "generatedAt": datetime.now(UTC).isoformat(timespec="seconds"),
        "verdict": verdict,
        "tp100AndFp0Enforced": all_tp_100,
        "dryrunReport": dryrun,
        "monitors": active_monitors,
        "placement": placement,
        "placementError": placement_error,
        "policyViolations": policy_violations,
    }
    if output_dir is not None:
        out_dir = Path(output_dir) / "p10_monitoring"
        out_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            out_dir / "custody-verify.json",
            json.dumps(receipt, indent=2, sort_keys=True) + "\n",
        )
    return receipt


__all__ = [
    "AIRGAP_CUSTODY_TIERS",
    "ALL_CUSTODY_TIERS",
    "CUSTODY_VERIFY_SCHEMA",
    "POLICY_DIFF_SCHEMA",
    "OikosMount",
    "OikosPolicyState",
    "build_oikos_custody_tetragon_monitors",
    "default_custody_synthetic_traces",
    "parse_memory_to_mib",
    "parse_oikos_host_policy",
    "policy_reachability_diff",
    "run_custody_verify",
]
