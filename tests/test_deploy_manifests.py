"""What the runner's image and manifests promise. Oikos applies them, so a slip here is found late. (AUDIT-212)"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

DEPLOY = Path(__file__).resolve().parent.parent / "deploy"


@pytest.fixture(scope="module")
def objects() -> dict[str, dict]:
    docs = yaml.safe_load_all((DEPLOY / "oikos/apps/audit-core/audit-core.yaml").read_text())
    return {d["kind"]: d for d in docs}


@pytest.fixture(scope="module")
def policy() -> dict:
    return yaml.safe_load((DEPLOY / "oikos/policies/cilium/audit-core/policy.yaml").read_text())


def test_no_egress_at_all(policy):
    spec = policy["spec"]
    assert spec["egress"] == []
    assert spec["endpointSelector"] == {}
    assert spec["enableDefaultDeny"] == {"ingress": True, "egress": True}


def test_only_the_mcp_port_is_reachable(policy):
    ports = [p["port"] for r in policy["spec"]["ingress"] for t in r["toPorts"] for p in t["ports"]]
    assert ports == ["8350"]


def test_every_container_is_confined(objects):
    pod = objects["Deployment"]["spec"]["template"]["spec"]
    assert pod["hostUsers"] is False
    assert pod["automountServiceAccountToken"] is False
    for c in pod["initContainers"] + pod["containers"]:
        sec = c["securityContext"]
        assert sec["allowPrivilegeEscalation"] is False
        assert sec["readOnlyRootFilesystem"] is True
        assert sec["capabilities"] == {"drop": ["ALL"]}
        assert "privileged" not in sec


def test_the_pod_waits_for_the_offline_doctor(objects):
    first = objects["Deployment"]["spec"]["template"]["spec"]["initContainers"][0]
    assert first["command"] == ["audit-core", "runner-doctor"]


def test_secrets_lie_where_the_sandbox_hides_them(objects):
    # The sandbox puts an empty /run over the pod's; anywhere else a build could read them.
    spec = objects["Deployment"]["spec"]["template"]["spec"]
    secret = {v["name"] for v in spec["volumes"] if "secret" in v}
    mounts = {m["name"]: m["mountPath"] for m in spec["containers"][0]["volumeMounts"]}
    assert secret and all(mounts[n].startswith("/run/") for n in secret)
    assert not secret & {m["name"] for m in spec["initContainers"][0]["volumeMounts"]}


def test_ffi_is_off_and_the_sandbox_required(objects):
    env = {e["name"]: e.get("value")
           for e in objects["Deployment"]["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert env["FOUNDRY_FFI"] == "false"
    assert env["AUDIT_CORE_SANDBOX"] == "require"


def test_every_download_of_the_image_is_pinned():
    tools = json.loads((DEPLOY / "oci/tools.json").read_text())
    solc = json.loads((DEPLOY / "oci/solc.json").read_text())
    digests = [t["sha256"] for t in tools] + [v.split()[0] for v in solc.values()]
    assert all(re.fullmatch(r"[0-9a-f]{64}", d) for d in digests)
    text = (DEPLOY / "oci/Dockerfile").read_text()
    logos = re.findall(r"^ARG LOGOS_IMAGE=(\S+)", text, re.M)
    base = [b for b in re.findall(r"^FROM (\S+)", text, re.M) if b not in ("base", "${LOGOS_IMAGE}")]
    assert base and len(logos) == 1
    assert all("@sha256:" in b for b in base + logos)
    assert re.search(r"cargo install --git \S+ --rev [0-9a-f]{40} --locked", text)


def test_the_doctor_checks_what_the_image_ships():
    from audit_core.runner_doctor import COMPILERS, SHIPPED

    shipped = {b for t in json.loads((DEPLOY / "oci/tools.json").read_text()) for b in t["binaries"]}
    assert shipped <= set(SHIPPED)
    assert set(COMPILERS) <= set(json.loads((DEPLOY / "oci/solc.json").read_text()))


def test_python_312_floor_and_four_package_workspace():
    """AUDIT-212 / STRUCTURE: Python >=3.12 floor and 4-package uv workspace."""
    import importlib.util
    import tomllib

    root = DEPLOY.parent
    pyproject = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["requires-python"] == ">=3.12"
    assert pyproject["tool"]["uv"]["workspace"]["members"] == ["packages/*"]

    expected = {
        "audit-schema": "audit_schema",
        "audit-evm": "audit_evm",
        "audit-pipeline": "audit_pipeline",
        "audit-mcp": "audit_mcp",
    }
    for pkg_dir, mod_name in expected.items():
        pkg_root = root / "packages" / pkg_dir
        meta = tomllib.loads((pkg_root / "pyproject.toml").read_text(encoding="utf-8"))
        assert meta["project"]["name"] == pkg_dir
        assert meta["project"]["requires-python"] == ">=3.12"
        init_py = pkg_root / "src" / mod_name / "__init__.py"
        assert init_py.is_file()
        spec = importlib.util.spec_from_file_location(mod_name, init_py)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        assert mod.__all__
