"""``infra_policy`` CPG & attack-surface extractor (BASANOS-220).

Normalizes Kubernetes / Talos manifests, Cilium ``NetworkPolicy`` /
``CiliumNetworkPolicy``, Kyverno ``ClusterPolicy`` / ``Policy``, OPA Rego,
``Dockerfile``, Terraform (``.tf``), and GitHub Actions workflows into
``basanos.facts-v1`` ``config_grants``, ``trust_boundaries``, and
``authz_predicates``—and flags ``host_mount``, ``privileged: true``, unpinned
``:latest`` tags, and wildcard egress grants in ``attack-surface.json``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

from audit_core.facts.schema import FactBundle

_SKIP_DIRS = frozenset({
    "third_party", "vendor", "node_modules", "lib", ".git", "target", "build",
    "dist", ".venv", "venv",
})

_SHA_PIN_RE = re.compile(r"@[0-9a-f]{40}\b")
_IMAGE_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
_REGO_PACKAGE_RE = re.compile(r"^\s*package\s+([\w.]+)", re.MULTILINE)
_REGO_RULE_RE = re.compile(r"^\s*(allow|deny|violation|warn)\b([^\n{]*)", re.MULTILINE)
_TF_RESOURCE_RE = re.compile(r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{')


def _find_line(text: str, needle: str, default: int = 1) -> int:
    idx = text.find(needle)
    return text.count("\n", 0, idx) + 1 if idx >= 0 else default


def _is_unpinned_image(image: str) -> bool:
    img = image.strip()
    if not img or img.lower() == "scratch":
        return False
    if _IMAGE_DIGEST_RE.search(img):
        return False
    last_seg = img.rsplit("/", 1)[-1]
    if ":" not in last_seg:
        return True
    tag = last_seg.rsplit(":", 1)[-1].strip().lower()
    return tag in ("latest", "")


def _iter_infra_files(repo: Path, scope: Mapping[str, Any] | None = None) -> list[Path]:
    repo = Path(repo)
    if scope and isinstance(scope.get("inScope"), list) and scope["inScope"]:
        out: list[Path] = []
        for entry in scope["inScope"]:
            if not isinstance(entry, str):
                continue
            p = repo / entry
            if p.is_file() and (
                p.suffix.lower() in (".yaml", ".yml", ".rego", ".tf", ".hcl")
                or p.name.startswith("Dockerfile")
            ):
                out.append(p)
        if out:
            return sorted(set(out))

    files: list[Path] = []
    for path in repo.rglob("*"):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(repo).parts
        if any(part in _SKIP_DIRS for part in rel_parts[:-1]):
            continue
        if (
            path.suffix.lower() in (".yaml", ".yml", ".rego", ".tf")
            or path.name.startswith("Dockerfile")
        ):
            files.append(path)
    return sorted(set(files))


def _pod_spec(doc: Mapping[str, Any]) -> Mapping[str, Any] | None:
    spec = doc.get("spec")
    if not isinstance(spec, Mapping):
        return None
    if isinstance(spec.get("containers"), list):
        return spec
    tmpl = spec.get("template")
    if isinstance(tmpl, Mapping) and isinstance(tmpl.get("spec"), Mapping):
        return tmpl["spec"]
    job_tmpl = spec.get("jobTemplate")
    if isinstance(job_tmpl, Mapping):
        jt_spec = job_tmpl.get("spec")
        if isinstance(jt_spec, Mapping):
            t2 = jt_spec.get("template")
            if isinstance(t2, Mapping) and isinstance(t2.get("spec"), Mapping):
                return t2["spec"]
    return None


def _extract_k8s_or_gha_yaml(rel: str, text: str, bundle: FactBundle, seq: list[int]) -> None:
    try:
        docs = [d for d in yaml.safe_load_all(text) if isinstance(d, Mapping)]
    except yaml.YAMLError:
        return

    # GitHub Actions workflow detection
    is_gha = ".github/workflows/" in rel or ("jobs" in (docs[0] if docs else {}) and ("on" in docs[0] or True in docs[0]))
    if is_gha and docs:
        wf = docs[0]
        wf_name = str(wf.get("name") or Path(rel).stem)
        wf_sym = f"infra:{rel}:workflow:{wf_name}"
        bundle.add("symbols", {
            "symbol_id": wf_sym,
            "substrate": "infra_policy",
            "name": wf_name,
            "qualified_name": f"{rel}::{wf_name}",
            "kind": "github_workflow",
            "file": rel,
            "line_start": 1,
            "line_end": max(1, text.count("\n") + 1),
            "signature": f"workflow {wf_name}",
            "visibility": "public",
            "is_unsafe": False,
        })
        on_block = wf.get("on") if "on" in wf else wf.get(True)
        if (isinstance(on_block, Mapping) and "pull_request_target" in on_block) or (
            isinstance(on_block, list) and "pull_request_target" in on_block
        ) or on_block == "pull_request_target":
            seq[0] += 1
            bundle.add("config_grants", {
                "grant_id": f"infra:grant:{rel}:{seq[0]}",
                "resource_kind": "GitHubWorkflow",
                "resource_name": wf_name,
                "grant_type": "trigger",
                "value": "pull_request_target",
                "risk_flag": "pr_target_trigger",
                "file": rel,
                "line": _find_line(text, "pull_request_target"),
            })
        if wf.get("permissions") == "write-all":
            seq[0] += 1
            bundle.add("config_grants", {
                "grant_id": f"infra:grant:{rel}:{seq[0]}",
                "resource_kind": "GitHubWorkflow",
                "resource_name": wf_name,
                "grant_type": "permissions",
                "value": "write-all",
                "risk_flag": "wildcard_permissions",
                "file": rel,
                "line": _find_line(text, "write-all"),
            })
        jobs = wf.get("jobs")
        if isinstance(jobs, Mapping):
            for jname, job in jobs.items():
                if not isinstance(job, Mapping):
                    continue
                for step in job.get("steps") or []:
                    if not isinstance(step, Mapping):
                        continue
                    uses = step.get("uses")
                    if isinstance(uses, str) and not uses.startswith("./") and not _SHA_PIN_RE.search(uses):
                        seq[0] += 1
                        bundle.add("config_grants", {
                            "grant_id": f"infra:grant:{rel}:{seq[0]}",
                            "resource_kind": "GitHubWorkflowJob",
                            "resource_name": f"{wf_name}.{jname}",
                            "grant_type": "action_ref",
                            "value": uses,
                            "risk_flag": "unpinned_action",
                            "file": rel,
                            "line": _find_line(text, uses),
                        })
        return

    for idx, doc in enumerate(docs):
        kind = str(doc.get("kind") or "")
        if not kind:
            # Talos machine config detection
            if "machine" in doc and "cluster" in doc:
                kind = "TalosMachineConfig"
            else:
                continue
        raw_meta = doc.get("metadata")
        meta: Mapping[str, Any] = raw_meta if isinstance(raw_meta, Mapping) else {}
        res_name = str(meta.get("name") or f"{kind.lower()}-{idx}")
        r_sym = f"infra:{rel}:{kind}:{res_name}"
        r_line = _find_line(text, res_name)
        bundle.add("symbols", {
            "symbol_id": r_sym,
            "substrate": "infra_policy",
            "name": res_name,
            "qualified_name": f"{kind}/{res_name}",
            "kind": kind,
            "file": rel,
            "line_start": r_line,
            "line_end": r_line,
            "signature": f"{kind} {res_name}",
            "visibility": "public",
            "is_unsafe": False,
        })

        # 1. Pod / Workload security context, host mounts, images
        pspec = _pod_spec(doc)
        if pspec is not None:
            for hflag in ("hostNetwork", "hostPID", "hostIPC"):
                if pspec.get(hflag) is True:
                    seq[0] += 1
                    bundle.add("config_grants", {
                        "grant_id": f"infra:grant:{rel}:{seq[0]}",
                        "resource_kind": kind,
                        "resource_name": res_name,
                        "grant_type": hflag,
                        "value": "true",
                        "risk_flag": "host_namespace",
                        "file": rel,
                        "line": _find_line(text, hflag, r_line),
                    })
            for vol in pspec.get("volumes") or []:
                if isinstance(vol, Mapping) and isinstance(vol.get("hostPath"), Mapping):
                    hp = str(vol["hostPath"].get("path") or "/")
                    seq[0] += 1
                    bundle.add("config_grants", {
                        "grant_id": f"infra:grant:{rel}:{seq[0]}",
                        "resource_kind": kind,
                        "resource_name": res_name,
                        "grant_type": "host_mount",
                        "value": hp,
                        "risk_flag": "host_mount",
                        "file": rel,
                        "line": _find_line(text, "hostPath", r_line),
                    })
                    seq[1] += 1
                    bundle.add("trust_boundaries", {
                        "boundary_id": f"infra:tb:{rel}:{seq[1]}",
                        "symbol_id": r_sym,
                        "src_zone": f"pod:{res_name}",
                        "dst_zone": f"host_fs:{hp}",
                        "mechanism": "k8s_hostPath",
                        "file": rel,
                        "line": _find_line(text, "hostPath", r_line),
                    })
            containers = [
                *(pspec.get("containers") or []),
                *(pspec.get("initContainers") or []),
            ]
            for c in containers:
                if not isinstance(c, Mapping):
                    continue
                cname = str(c.get("name") or "container")
                image = str(c.get("image") or "")
                if _is_unpinned_image(image):
                    seq[0] += 1
                    bundle.add("config_grants", {
                        "grant_id": f"infra:grant:{rel}:{seq[0]}",
                        "resource_kind": kind,
                        "resource_name": f"{res_name}/{cname}",
                        "grant_type": "container_image",
                        "value": image,
                        "risk_flag": "unpinned_image_tag",
                        "file": rel,
                        "line": _find_line(text, image, r_line),
                    })
                sc = c.get("securityContext")
                if isinstance(sc, Mapping):
                    if sc.get("privileged") is True:
                        seq[0] += 1
                        bundle.add("config_grants", {
                            "grant_id": f"infra:grant:{rel}:{seq[0]}",
                            "resource_kind": kind,
                            "resource_name": f"{res_name}/{cname}",
                            "grant_type": "privileged",
                            "value": "true",
                            "risk_flag": "privileged_container",
                            "file": rel,
                            "line": _find_line(text, "privileged", r_line),
                        })
                        seq[1] += 1
                        bundle.add("trust_boundaries", {
                            "boundary_id": f"infra:tb:{rel}:{seq[1]}",
                            "symbol_id": r_sym,
                            "src_zone": f"container:{cname}",
                            "dst_zone": "host_kernel",
                            "mechanism": "privileged_true",
                            "file": rel,
                            "line": _find_line(text, "privileged", r_line),
                        })
                    if sc.get("allowPrivilegeEscalation") is True:
                        seq[0] += 1
                        bundle.add("config_grants", {
                            "grant_id": f"infra:grant:{rel}:{seq[0]}",
                            "resource_kind": kind,
                            "resource_name": f"{res_name}/{cname}",
                            "grant_type": "allowPrivilegeEscalation",
                            "value": "true",
                            "risk_flag": "privilege_escalation",
                            "file": rel,
                            "line": _find_line(text, "allowPrivilegeEscalation", r_line),
                        })

        # 2. Cilium / Kubernetes NetworkPolicy wildcard egress
        if kind in ("NetworkPolicy", "CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy"):
            raw_spec = doc.get("spec")
            spec: Mapping[str, Any] = raw_spec if isinstance(raw_spec, Mapping) else {}
            egress_rules = spec.get("egress") or []
            if isinstance(egress_rules, list):
                for rule in egress_rules:
                    wildcard_val = ""
                    if rule == {} or rule is None:
                        wildcard_val = "{}"
                    elif isinstance(rule, Mapping):
                        entities = rule.get("toEntities") or []
                        if isinstance(entities, list) and any(e in ("world", "all") for e in entities):
                            wildcard_val = f"toEntities:{entities}"
                        cidrs = rule.get("toCIDR") or []
                        if isinstance(cidrs, list) and any(c in ("0.0.0.0/0", "::/0") for c in cidrs):
                            wildcard_val = f"toCIDR:{cidrs}"
                        for to_item in rule.get("to") or []:
                            if isinstance(to_item, Mapping):
                                ipb = to_item.get("ipBlock")
                                if isinstance(ipb, Mapping) and ipb.get("cidr") in ("0.0.0.0/0", "::/0"):
                                    wildcard_val = f"ipBlock:{ipb.get('cidr')}"
                    if wildcard_val:
                        seq[0] += 1
                        bundle.add("config_grants", {
                            "grant_id": f"infra:grant:{rel}:{seq[0]}",
                            "resource_kind": kind,
                            "resource_name": res_name,
                            "grant_type": "egress",
                            "value": wildcard_val,
                            "risk_flag": "wildcard_egress",
                            "file": rel,
                            "line": _find_line(text, "egress", r_line),
                        })
                        seq[1] += 1
                        bundle.add("trust_boundaries", {
                            "boundary_id": f"infra:tb:{rel}:{seq[1]}",
                            "symbol_id": r_sym,
                            "src_zone": f"netpol:{res_name}",
                            "dst_zone": "external_world",
                            "mechanism": f"{kind}:wildcard_egress",
                            "file": rel,
                            "line": _find_line(text, "egress", r_line),
                        })

        # 3. Kyverno admission policies -> authz_predicates
        if kind in ("ClusterPolicy", "Policy") and "kyverno.io" in str(doc.get("apiVersion") or ""):
            raw_k_spec = doc.get("spec")
            kspec: Mapping[str, Any] = raw_k_spec if isinstance(raw_k_spec, Mapping) else {}
            for rule in kspec.get("rules") or []:
                if isinstance(rule, Mapping):
                    rname = str(rule.get("name") or "rule")
                    seq[2] += 1
                    bundle.add("authz_predicates", {
                        "predicate_id": f"infra:auth:{rel}:{seq[2]}",
                        "symbol_id": r_sym,
                        "predicate_kind": "kyverno_admission",
                        "expression": f"{res_name}:{rname}",
                        "enforcer": "kyverno",
                        "file": rel,
                        "line": _find_line(text, rname, r_line),
                    })

        # 4. RBAC wildcard grants
        if kind in ("ClusterRole", "Role"):
            for rule in doc.get("rules") or []:
                if isinstance(rule, Mapping):
                    verbs = rule.get("verbs") or []
                    resources = rule.get("resources") or []
                    if "*" in verbs or "*" in resources:
                        seq[0] += 1
                        bundle.add("config_grants", {
                            "grant_id": f"infra:grant:{rel}:{seq[0]}",
                            "resource_kind": kind,
                            "resource_name": res_name,
                            "grant_type": "rbac_rule",
                            "value": f"verbs={verbs},resources={resources}",
                            "risk_flag": "wildcard_rbac",
                            "file": rel,
                            "line": _find_line(text, "*", r_line),
                        })


def _extract_dockerfile(rel: str, text: str, bundle: FactBundle, seq: list[int]) -> None:
    d_sym = f"infra:{rel}:Dockerfile"
    bundle.add("symbols", {
        "symbol_id": d_sym,
        "substrate": "infra_policy",
        "name": Path(rel).name,
        "qualified_name": rel,
        "kind": "dockerfile",
        "file": rel,
        "line_start": 1,
        "line_end": max(1, text.count("\n") + 1),
        "signature": f"Dockerfile {rel}",
        "visibility": "public",
        "is_unsafe": False,
    })
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        upper = stripped.upper()
        if upper.startswith("FROM "):
            parts = stripped.split()
            img = parts[1] if len(parts) > 1 else ""
            if img.startswith("--"):
                img = parts[2] if len(parts) > 2 else ""
            if _is_unpinned_image(img):
                seq[0] += 1
                bundle.add("config_grants", {
                    "grant_id": f"infra:grant:{rel}:{seq[0]}",
                    "resource_kind": "Dockerfile",
                    "resource_name": rel,
                    "grant_type": "base_image",
                    "value": img,
                    "risk_flag": "unpinned_image_tag",
                    "file": rel,
                    "line": idx,
                })
        elif upper.startswith("USER ") and stripped.split()[1].lower() in ("root", "0", "0:0"):
            seq[0] += 1
            bundle.add("config_grants", {
                "grant_id": f"infra:grant:{rel}:{seq[0]}",
                "resource_kind": "Dockerfile",
                "resource_name": rel,
                "grant_type": "user",
                "value": stripped.split()[1],
                "risk_flag": "root_user",
                "file": rel,
                "line": idx,
            })


def _extract_rego(rel: str, text: str, bundle: FactBundle, seq: list[int]) -> None:
    pkg_m = _REGO_PACKAGE_RE.search(text)
    pkg = pkg_m.group(1) if pkg_m else Path(rel).stem
    for rm in _REGO_RULE_RE.finditer(text):
        rname = rm.group(1)
        line = text.count("\n", 0, rm.start()) + 1
        sym = f"infra:{rel}:rego:{pkg}.{rname}:{line}"
        bundle.add("symbols", {
            "symbol_id": sym,
            "substrate": "infra_policy",
            "name": rname,
            "qualified_name": f"{pkg}.{rname}",
            "kind": "rego_rule",
            "file": rel,
            "line_start": line,
            "line_end": line,
            "signature": rm.group(0).strip(),
            "visibility": "public",
            "is_unsafe": False,
        })
        seq[2] += 1
        bundle.add("authz_predicates", {
            "predicate_id": f"infra:auth:{rel}:{seq[2]}",
            "symbol_id": sym,
            "predicate_kind": "opa_rego",
            "expression": rm.group(0).strip(),
            "enforcer": f"opa:{pkg}",
            "file": rel,
            "line": line,
        })


def _extract_terraform(rel: str, text: str, bundle: FactBundle, seq: list[int]) -> None:
    for tm in _TF_RESOURCE_RE.finditer(text):
        rtype, rname = tm.group(1), tm.group(2)
        line = text.count("\n", 0, tm.start()) + 1
        sym = f"infra:{rel}:tf:{rtype}.{rname}:{line}"
        bundle.add("symbols", {
            "symbol_id": sym,
            "substrate": "infra_policy",
            "name": rname,
            "qualified_name": f"{rtype}.{rname}",
            "kind": "terraform_resource",
            "file": rel,
            "line_start": line,
            "line_end": line,
            "signature": f'resource "{rtype}" "{rname}"',
            "visibility": "public",
            "is_unsafe": False,
        })
        window = text[tm.end() : min(len(text), tm.end() + 1200)]
        if "0.0.0.0/0" in window:
            seq[0] += 1
            bundle.add("config_grants", {
                "grant_id": f"infra:grant:{rel}:{seq[0]}",
                "resource_kind": rtype,
                "resource_name": rname,
                "grant_type": "cidr_block",
                "value": "0.0.0.0/0",
                "risk_flag": "wildcard_egress",
                "file": rel,
                "line": line + window.count("\n", 0, window.find("0.0.0.0/0")),
            })


def extract_infra_facts(
    repo: Path, scope: Mapping[str, Any] | None = None
) -> FactBundle:
    """Extract ``basanos.facts-v1`` tables from K8s/Cilium/Kyverno/Rego/Dockerfile/GHA/TF."""
    repo = Path(repo)
    bundle = FactBundle()
    seq = [0, 0, 0]  # grant, trust_boundary, authz
    for path in _iter_infra_files(repo, scope):
        rel = path.relative_to(repo).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if path.name.startswith("Dockerfile"):
            _extract_dockerfile(rel, text, bundle, seq)
        elif path.suffix.lower() == ".rego":
            _extract_rego(rel, text, bundle, seq)
        elif path.suffix.lower() == ".tf":
            _extract_terraform(rel, text, bundle, seq)
        elif path.suffix.lower() in (".yaml", ".yml"):
            _extract_k8s_or_gha_yaml(rel, text, bundle, seq)
    bundle.validate()
    return bundle


def extract_infra_skeleton(
    repo: Path, scope: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    bundle = extract_infra_facts(repo, scope)
    by_file: dict[str, list[dict[str, Any]]] = {}
    for sym in bundle.rows("symbols"):
        by_file.setdefault(sym["file"], []).append(sym)
    return {
        "substrate": "infra_policy",
        "files": [
            {
                "path": f,
                "language": "infra",
                "functions": len(syms),
                "declarations": [s["signature"] for s in syms],
            }
            for f, syms in sorted(by_file.items())
        ],
        "totalFiles": len(by_file),
    }


def extract_infra_attack_surface(
    repo: Path, scope: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """Emit ``attack-surface.json`` section flagging risky infra grants."""
    bundle = extract_infra_facts(repo, scope)
    flagged = [g for g in bundle.rows("config_grants") if g.get("risk_flag")]
    return {
        "substrate": "infra_policy",
        "flaggedGrants": flagged,
        "riskFlags": sorted({g["risk_flag"] for g in flagged}),
        "trustBoundaries": bundle.rows("trust_boundaries"),
        "admissionPolicies": bundle.rows("authz_predicates"),
    }
