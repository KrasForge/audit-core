"""Multi-substrate ``p0`` ``scope-recon`` & ``sbom`` helpers (BASANOS-212).

Covers Rust (``Cargo.lock``), C/C++ (``compile_commands.json`` / ``CMakeLists.txt``),
Python (``uv.lock`` / ``requirements.txt``), Node/TS (``package-lock.json``),
Java (Maven ``pom.xml`` / Gradle), and Kubernetes / Terraform manifests.

- Deterministically excludes ``third_party/``, ``vendor/``, ``node_modules/``,
  ``lib/``, tests, benchmarks, and generated bindings.
- Emits CycloneDX 1.5 JSON and ``dependencies.parquet`` (conforming to the
  ``basanos.facts-v1`` ``dependencies`` table schema).
"""

from __future__ import annotations

import hashlib
import json
import re
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

from audit_core.facts.parquet_io import write_parquet
from audit_core.facts.schema import TABLE_SCHEMAS
from audit_core.substrates.protocol import SubstrateId

#: Directories deterministically excluded from first-party scope & lockfile walks.
EXCLUDED_DIRS: frozenset[str] = frozenset({
    "third_party",
    "vendor",
    "node_modules",
    "lib",
    ".git",
    "target",
    "build",
    "dist",
    "out",
    "artifacts",
    "cache",
    ".venv",
    "venv",
    "__pycache__",
    "test",
    "tests",
    "__tests__",
    "spec",
    "specs",
    "bench",
    "benches",
    "benchmarks",
    "testdata",
    "fixtures",
    "generated",
    "gen",
    "bindings",
    "typechain",
    "typechain-types",
    "coverage",
    "broadcast",
    "mock",
    "mocks",
})

_EXCLUDED_FILE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:^|/)test_[^/]+\.py$"),
    re.compile(r"_test\.(?:py|go|rs|c|cc|cpp)$"),
    re.compile(r"\.(?:test|spec)\.(?:ts|tsx|js|jsx|mjs)$"),
    re.compile(r"(?:Test|Tests|IT|Bench|Benchmark)\.java$"),
    re.compile(r"\.(?:t|s)\.sol$"),
    re.compile(r"(?:\.pb\.go|_pb2\.py|\.gen\.[^/]+|_generated\.[^/]+|\.g\.dart)$"),
    re.compile(r"(?:^|/)[^/]*_bench\.[^/]+$"),
)

_EXT_TO_LANGUAGE: dict[str, tuple[str, SubstrateId]] = {
    ".sol": ("solidity", SubstrateId.EVM_PROTOCOL),
    ".vy": ("vyper", SubstrateId.EVM_PROTOCOL),
    ".rs": ("rust", SubstrateId.SYSTEMS_NATIVE),
    ".c": ("c", SubstrateId.SYSTEMS_NATIVE),
    ".h": ("c", SubstrateId.SYSTEMS_NATIVE),
    ".cc": ("cpp", SubstrateId.SYSTEMS_NATIVE),
    ".cpp": ("cpp", SubstrateId.SYSTEMS_NATIVE),
    ".cxx": ("cpp", SubstrateId.SYSTEMS_NATIVE),
    ".hpp": ("cpp", SubstrateId.SYSTEMS_NATIVE),
    ".hh": ("cpp", SubstrateId.SYSTEMS_NATIVE),
    ".go": ("go", SubstrateId.SYSTEMS_NATIVE),
    ".py": ("python", SubstrateId.APP_SERVICE),
    ".ts": ("typescript", SubstrateId.APP_SERVICE),
    ".tsx": ("typescript", SubstrateId.APP_SERVICE),
    ".js": ("javascript", SubstrateId.APP_SERVICE),
    ".jsx": ("javascript", SubstrateId.APP_SERVICE),
    ".mjs": ("javascript", SubstrateId.APP_SERVICE),
    ".java": ("java", SubstrateId.APP_SERVICE),
    ".kt": ("kotlin", SubstrateId.APP_SERVICE),
    ".sql": ("sql", SubstrateId.APP_SERVICE),
    ".yaml": ("yaml", SubstrateId.INFRA_POLICY),
    ".yml": ("yaml", SubstrateId.INFRA_POLICY),
    ".tf": ("terraform", SubstrateId.INFRA_POLICY),
    ".hcl": ("hcl", SubstrateId.INFRA_POLICY),
    ".rego": ("rego", SubstrateId.INFRA_POLICY),
    ".nix": ("nix", SubstrateId.INFRA_POLICY),
    ".service": ("systemd", SubstrateId.INFRA_POLICY),
    ".slice": ("systemd", SubstrateId.INFRA_POLICY),
    ".socket": ("systemd", SubstrateId.INFRA_POLICY),
    ".nft": ("nftables", SubstrateId.INFRA_POLICY),
    ".bwrap": ("bubblewrap", SubstrateId.INFRA_POLICY),
    ".sv": ("systemverilog", SubstrateId.HW_RTL),
    ".svh": ("systemverilog", SubstrateId.HW_RTL),
    ".v": ("verilog", SubstrateId.HW_RTL),
    ".vh": ("verilog", SubstrateId.HW_RTL),
    ".il": ("rtlil", SubstrateId.HW_RTL),
    ".rtlil": ("rtlil", SubstrateId.HW_RTL),
}

_LOCKFILE_NAMES: frozenset[str] = frozenset({
    "Cargo.lock",
    "uv.lock",
    "package-lock.json",
    "compile_commands.json",
    "CMakeLists.txt",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "gradle.lockfile",
    ".terraform.lock.hcl",
})

_CMAKE_FIND_RE = re.compile(r"\bfind_package\s*\(\s*([A-Za-z0-9_.-]+)(?:\s+([0-9][0-9.]*))?")
_CMAKE_FETCH_RE = re.compile(
    r"FetchContent_Declare\s*\(\s*([A-Za-z0-9_.-]+)[^)]*(?:GIT_TAG\s+([^\s)]+))?",
    re.DOTALL,
)
_GRADLE_DEP_RE = re.compile(
    r"(?:implementation|api|compileOnly|runtimeOnly)\s*\(?\s*['\"]([^:'\"]+):([^:'\"]+):([^'\"]+)['\"]"
)
_TF_PROVIDER_RE = re.compile(r'provider\s+"([^"]+)"\s*\{([^}]*)\}', re.DOTALL)
_TF_MODULE_RE = re.compile(r'module\s+"([^"]+)"\s*\{([^}]*)\}', re.DOTALL)
_TF_LOCK_PROVIDER_RE = re.compile(
    r'provider\s+"([^"]+)"\s*\{[^}]*version\s*=\s*"([^"]+)"', re.DOTALL
)


def is_excluded_path(rel_posix: str) -> tuple[bool, str]:
    """Return ``(True, reason)`` if *rel_posix* falls under an excluded dir/pattern."""
    parts = Path(rel_posix).parts
    for part in parts[:-1]:
        if part in EXCLUDED_DIRS:
            return True, f"excluded_dir:{part}"
    if parts and parts[-1] in EXCLUDED_DIRS:
        return True, f"excluded_dir:{parts[-1]}"
    for pat in _EXCLUDED_FILE_PATTERNS:
        if pat.search(rel_posix):
            return True, f"excluded_pattern:{pat.pattern}"
    return False, ""


@dataclass(frozen=True, slots=True)
class DependencyRecord:
    """One normalized SBOM dependency matching ``basanos.facts-v1`` ``dependencies``."""

    name: str
    version: str
    ecosystem: str
    purl: str
    lockfile: str
    checksum: str = ""
    direct: bool = True

    def dep_id(self) -> str:
        raw = f"{self.ecosystem}:{self.name}@{self.version}:{self.lockfile}"
        return "dep:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_fact_row(self) -> dict[str, Any]:
        return {
            "dep_id": self.dep_id(),
            "name": self.name,
            "version": self.version,
            "ecosystem": self.ecosystem,
            "purl": self.purl,
            "lockfile": self.lockfile,
            "checksum": self.checksum,
            "direct": self.direct,
        }

    def to_cyclonedx_component(self) -> dict[str, Any]:
        comp: dict[str, Any] = {
            "type": "library",
            "name": self.name,
            "version": self.version,
            "purl": self.purl,
            "properties": [
                {"name": "basanos:ecosystem", "value": self.ecosystem},
                {"name": "basanos:lockfile", "value": self.lockfile},
                {"name": "basanos:direct", "value": "true" if self.direct else "false"},
            ],
        }
        if self.checksum:
            comp["hashes"] = [{"alg": "SHA-256", "content": self.checksum}]
        return comp


@dataclass
class MultiSubstrateScope:
    """Deterministic multi-substrate ``scope-recon`` result."""

    in_scope: list[str] = field(default_factory=list)
    excluded: list[dict[str, str]] = field(default_factory=list)
    substrates: list[str] = field(default_factory=list)
    language_counts: dict[str, int] = field(default_factory=dict)
    lockfiles: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "inScope": list(self.in_scope),
            "excluded": list(self.excluded),
            "substrates": list(self.substrates),
            "languageCounts": dict(self.language_counts),
            "lockfiles": list(self.lockfiles),
        }


def run_multi_substrate_scope_recon(repo: Path) -> MultiSubstrateScope:
    """Walk *repo* deterministically, partitioning first-party sources from excluded trees."""
    repo = Path(repo)
    in_scope: list[str] = []
    excluded: list[dict[str, str]] = []
    lang_counts: dict[str, int] = {}
    substrates_found: set[SubstrateId] = set()
    lockfiles: list[str] = []

    for path in sorted(repo.rglob("*"), key=lambda p: p.relative_to(repo).as_posix()):
        if not path.is_file():
            continue
        rel = path.relative_to(repo).as_posix()
        is_excl, reason = is_excluded_path(rel)
        if is_excl:
            excluded.append({"path": rel, "reason": reason})
            continue

        if path.name in _LOCKFILE_NAMES:
            lockfiles.append(rel)
            substrates_found.add(SubstrateId.SUPPLY_CHAIN)

        if path.name.startswith("Dockerfile"):
            in_scope.append(rel)
            lang_counts["dockerfile"] = lang_counts.get("dockerfile", 0) + 1
            substrates_found.add(SubstrateId.INFRA_POLICY)
            continue

        ext = path.suffix.lower()
        if ext in _EXT_TO_LANGUAGE:
            lang, sid = _EXT_TO_LANGUAGE[ext]
            in_scope.append(rel)
            lang_counts[lang] = lang_counts.get(lang, 0) + 1
            substrates_found.add(sid)

    ordered_subs = [s.value for s in SubstrateId if s in substrates_found]
    return MultiSubstrateScope(
        in_scope=sorted(in_scope),
        excluded=excluded,
        substrates=ordered_subs,
        language_counts=dict(sorted(lang_counts.items())),
        lockfiles=sorted(lockfiles),
    )


# ── Lockfile & Manifest Parsers ──────────────────────────────────────────────


def _parse_cargo_lock(path: Path, rel: str) -> list[DependencyRecord]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    out: list[DependencyRecord] = []
    for pkg in data.get("package") or []:
        if not isinstance(pkg, Mapping):
            continue
        name = str(pkg.get("name") or "")
        version = str(pkg.get("version") or "")
        if not name:
            continue
        checksum = str(pkg.get("checksum") or "")
        is_local = "source" not in pkg
        out.append(DependencyRecord(
            name=name,
            version=version,
            ecosystem="cargo",
            purl=f"pkg:cargo/{name}@{version}",
            lockfile=rel,
            checksum=checksum,
            direct=is_local,
        ))
    return out


def _parse_uv_lock(path: Path, rel: str) -> list[DependencyRecord]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    out: list[DependencyRecord] = []
    for pkg in data.get("package") or []:
        if not isinstance(pkg, Mapping):
            continue
        name = str(pkg.get("name") or "")
        version = str(pkg.get("version") or "")
        if not name:
            continue
        checksum = ""
        sdist = pkg.get("sdist")
        if isinstance(sdist, Mapping) and isinstance(sdist.get("hash"), str):
            checksum = sdist["hash"].removeprefix("sha256:")
        elif isinstance(pkg.get("wheels"), list) and pkg["wheels"]:
            first_w = pkg["wheels"][0]
            if isinstance(first_w, Mapping) and isinstance(first_w.get("hash"), str):
                checksum = first_w["hash"].removeprefix("sha256:")
        out.append(DependencyRecord(
            name=name,
            version=version,
            ecosystem="pypi",
            purl=f"pkg:pypi/{name}@{version}",
            lockfile=rel,
            checksum=checksum,
            direct=False,
        ))
    return out


def _parse_package_lock(path: Path, rel: str) -> list[DependencyRecord]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(data, Mapping):
        return []
    out: list[DependencyRecord] = []
    packages = data.get("packages")
    if isinstance(packages, Mapping) and packages:
        root_pkg = packages.get("")
        direct_deps: set[str] = set()
        if isinstance(root_pkg, Mapping):
            for k in ("dependencies", "devDependencies", "optionalDependencies"):
                if isinstance(root_pkg.get(k), Mapping):
                    direct_deps.update(str(n) for n in root_pkg[k])
        for pkg_path, entry in sorted(packages.items()):
            if not pkg_path or not isinstance(entry, Mapping):
                continue
            name = str(entry.get("name") or pkg_path.rsplit("node_modules/", 1)[-1])
            version = str(entry.get("version") or "")
            if not name or not version:
                continue
            integrity = str(entry.get("integrity") or "")
            out.append(DependencyRecord(
                name=name,
                version=version,
                ecosystem="npm",
                purl=f"pkg:npm/{name}@{version}",
                lockfile=rel,
                checksum=integrity,
                direct=name in direct_deps,
            ))
        return out

    # lockfileVersion 1 fallback
    deps = data.get("dependencies")
    if isinstance(deps, Mapping):
        for name, entry in sorted(deps.items()):
            if not isinstance(entry, Mapping):
                continue
            version = str(entry.get("version") or "")
            out.append(DependencyRecord(
                name=str(name),
                version=version,
                ecosystem="npm",
                purl=f"pkg:npm/{name}@{version}",
                lockfile=rel,
                checksum=str(entry.get("integrity") or ""),
                direct=True,
            ))
    return out


def _parse_compile_commands(path: Path, rel: str) -> list[DependencyRecord]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    libs: set[str] = set()
    for entry in data:
        if not isinstance(entry, Mapping):
            continue
        cmd = str(entry.get("command") or " ".join(entry.get("arguments") or []))
        for m in re.finditer(r"(?:^|\s)-l([A-Za-z0-9_+-]+)", cmd):
            libs.add(m.group(1))
    return [
        DependencyRecord(
            name=lib,
            version="system",
            ecosystem="cpp",
            purl=f"pkg:generic/{lib}",
            lockfile=rel,
            direct=True,
        )
        for lib in sorted(libs)
    ]


def _parse_cmake(path: Path, rel: str) -> list[DependencyRecord]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    seen: dict[str, str] = {}
    for m in _CMAKE_FIND_RE.finditer(text):
        seen[m.group(1)] = m.group(2) or "unpinned"
    for m in _CMAKE_FETCH_RE.finditer(text):
        seen[m.group(1)] = m.group(2) or "unpinned"
    return [
        DependencyRecord(
            name=name,
            version=ver,
            ecosystem="cmake",
            purl=f"pkg:generic/{name}@{ver}",
            lockfile=rel,
            direct=True,
        )
        for name, ver in sorted(seen.items())
    ]


def _parse_maven_pom(path: Path, rel: str) -> list[DependencyRecord]:
    try:
        root = ET.fromstring(path.read_text(encoding="utf-8"))
    except (OSError, ET.ParseError):
        return []
    ns = ""
    if root.tag.startswith("{"):
        ns = root.tag.split("}", 1)[0] + "}"
    props: dict[str, str] = {}
    props_el = root.find(f"{ns}properties")
    if props_el is not None:
        for child in props_el:
            tag = child.tag.removeprefix(ns)
            if child.text:
                props[tag] = child.text.strip()
    out: list[DependencyRecord] = []
    for dep in root.findall(f".//{ns}dependency"):
        g = (dep.findtext(f"{ns}groupId") or "").strip()
        a = (dep.findtext(f"{ns}artifactId") or "").strip()
        v = (dep.findtext(f"{ns}version") or "managed").strip()
        if v.startswith("${") and v.endswith("}"):
            v = props.get(v[2:-1], v)
        if g and a:
            out.append(DependencyRecord(
                name=f"{g}:{a}",
                version=v,
                ecosystem="maven",
                purl=f"pkg:maven/{g}/{a}@{v}",
                lockfile=rel,
                direct=True,
            ))
    return out


def _parse_gradle(path: Path, rel: str) -> list[DependencyRecord]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    out: list[DependencyRecord] = []
    if path.name == "gradle.lockfile":
        for ln in text.splitlines():
            ln = ln.strip()
            if not ln or ln.startswith("#") or ln.startswith("empty="):
                continue
            coord = ln.split("=", 1)[0]
            parts = coord.split(":")
            if len(parts) == 3:
                g, a, v = parts
                out.append(DependencyRecord(
                    name=f"{g}:{a}",
                    version=v,
                    ecosystem="maven",
                    purl=f"pkg:maven/{g}/{a}@{v}",
                    lockfile=rel,
                    direct=False,
                ))
        return out
    for m in _GRADLE_DEP_RE.finditer(text):
        g, a, v = m.group(1), m.group(2), m.group(3)
        out.append(DependencyRecord(
            name=f"{g}:{a}",
            version=v,
            ecosystem="maven",
            purl=f"pkg:maven/{g}/{a}@{v}",
            lockfile=rel,
            direct=True,
        ))
    return out


def _parse_infra_deps(path: Path, rel: str) -> list[DependencyRecord]:
    out: list[DependencyRecord] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return out
    if path.name == ".terraform.lock.hcl":
        for m in _TF_LOCK_PROVIDER_RE.finditer(text):
            prov, ver = m.group(1), m.group(2)
            out.append(DependencyRecord(
                name=prov,
                version=ver,
                ecosystem="terraform",
                purl=f"pkg:terraform/{prov}@{ver}",
                lockfile=rel,
                direct=True,
            ))
        return out
    if path.suffix.lower() == ".tf":
        for m in _TF_MODULE_RE.finditer(text):
            mname, body = m.group(1), m.group(2)
            src_m = re.search(r'source\s*=\s*"([^"]+)"', body)
            ver_m = re.search(r'version\s*=\s*"([^"]+)"', body)
            if src_m:
                ver = ver_m.group(1) if ver_m else "unpinned"
                out.append(DependencyRecord(
                    name=f"{mname}:{src_m.group(1)}",
                    version=ver,
                    ecosystem="terraform",
                    purl=f"pkg:terraform/{mname}@{ver}",
                    lockfile=rel,
                    direct=True,
                ))
        return out
    if path.suffix.lower() in (".yaml", ".yml"):
        try:
            docs = [d for d in yaml.safe_load_all(text) if isinstance(d, Mapping)]
        except yaml.YAMLError:
            return out
        for doc in docs:
            spec = doc.get("spec")
            if not isinstance(spec, Mapping):
                continue
            pspec = spec
            if isinstance(spec.get("template"), Mapping) and isinstance(spec["template"].get("spec"), Mapping):
                pspec = spec["template"]["spec"]
            for c in (*(pspec.get("containers") or []), *(pspec.get("initContainers") or [])):
                if isinstance(c, Mapping) and isinstance(c.get("image"), str):
                    img = c["image"].strip()
                    name_part, _, ver_part = img.partition("@")
                    if not ver_part and ":" in img.rsplit("/", 1)[-1]:
                        name_part, ver_part = img.rsplit(":", 1)
                    ver = ver_part or "latest"
                    out.append(DependencyRecord(
                        name=name_part,
                        version=ver,
                        ecosystem="oci",
                        purl=f"pkg:oci/{name_part.rsplit('/', 1)[-1]}@{ver}",
                        lockfile=rel,
                        direct=True,
                    ))
    return out


def collect_multi_substrate_dependencies(repo: Path) -> list[DependencyRecord]:
    """Parse all non-excluded lockfiles/manifests in *repo* deterministically."""
    repo = Path(repo)
    records: list[DependencyRecord] = []
    for path in sorted(repo.rglob("*"), key=lambda p: p.relative_to(repo).as_posix()):
        if not path.is_file():
            continue
        rel = path.relative_to(repo).as_posix()
        excluded, _ = is_excluded_path(rel)
        if excluded:
            continue
        name = path.name
        if name == "Cargo.lock":
            records.extend(_parse_cargo_lock(path, rel))
        elif name == "uv.lock":
            records.extend(_parse_uv_lock(path, rel))
        elif name == "package-lock.json":
            records.extend(_parse_package_lock(path, rel))
        elif name == "compile_commands.json":
            records.extend(_parse_compile_commands(path, rel))
        elif name == "CMakeLists.txt":
            records.extend(_parse_cmake(path, rel))
        elif name == "pom.xml":
            records.extend(_parse_maven_pom(path, rel))
        elif name in ("build.gradle", "build.gradle.kts", "gradle.lockfile"):
            records.extend(_parse_gradle(path, rel))
        elif name == ".terraform.lock.hcl" or path.suffix.lower() in (".tf", ".yaml", ".yml"):
            records.extend(_parse_infra_deps(path, rel))

    # Deduplicate deterministically
    seen: set[tuple[str, str, str, str]] = set()
    unique: list[DependencyRecord] = []
    for rec in records:
        key = (rec.ecosystem, rec.name, rec.version, rec.lockfile)
        if key not in seen:
            seen.add(key)
            unique.append(rec)
    unique.sort(key=lambda r: (r.ecosystem, r.name, r.version, r.lockfile))
    return unique


def run_multi_substrate_sbom(
    repo: Path,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """Generate CycloneDX 1.5 JSON + ``dependencies.parquet`` across all substrates."""
    repo = Path(repo)
    deps = collect_multi_substrate_dependencies(repo)
    cyclonedx: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "components": [d.to_cyclonedx_component() for d in deps],
    }
    fact_rows = [d.to_fact_row() for d in deps]
    parquet_path: str = ""
    cyclonedx_path: str = ""
    if output_dir is not None:
        p0_dir = Path(output_dir) / "p0_scoping"
        p0_dir.mkdir(parents=True, exist_ok=True)
        pq = p0_dir / "dependencies.parquet"
        write_parquet(pq, TABLE_SCHEMAS["dependencies"], fact_rows)
        parquet_path = str(pq)
        cdx = p0_dir / "sbom.cdx.json"
        cdx.write_text(json.dumps(cyclonedx, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        cyclonedx_path = str(cdx)

    return {
        "cyclonedx": cyclonedx,
        "dependencies": fact_rows,
        "totalDependencies": len(deps),
        "ecosystems": sorted({d.ecosystem for d in deps}),
        "parquetPath": parquet_path,
        "cyclonedxPath": cyclonedx_path,
    }
