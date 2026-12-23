"""Nothing audit-core writes carries the target's secrets (AUDIT-202)."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

from audit_core import artifact_redaction as ar
from audit_core.artifact_io import atomic_write_text, write_text

SRC = Path(ar.__file__).parent
ALCHEMY = "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY"
MNEMONIC = ("legal winner thank year wave sausage worth useful legal winner thank yellow")
PRIVATE_KEY = "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690e"
SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a33ae9b2d0d1f4b7f1"


@pytest.fixture(autouse=True)
def _clean():
    ar.forget_secrets()
    yield
    ar.forget_secrets()


def _env(repo: Path) -> None:
    (repo / ".env").write_text(
        f"export MAINNET_RPC_URL=https://eth-mainnet.g.alchemy.com/v2/{ALCHEMY}\n"
        f'MNEMONIC="{MNEMONIC}"\nPRIVATE_KEY=0x{PRIVATE_KEY}\n'
        "OWNER=0x00000000219ab540356cBB839Cbe05303d7705Fa\nAPI_KEY=your-key-here\n")


def test_the_targets_env_is_scrubbed_from_every_p0_artefact(tmp_path) -> None:
    """The acceptance case, driven through the real CLI in its own process."""
    repo, out = tmp_path / "repo", tmp_path / "out"
    (repo / "src").mkdir(parents=True)
    _env(repo)
    # The secrets also sit where a scoping pass quotes them from.
    leak = f"https://eth-mainnet.g.alchemy.com/v2/{ALCHEMY} {MNEMONIC} 0x{PRIVATE_KEY}"
    (repo / "README.md").write_text(f"# T\n\nIn scope: src/V.sol\n\nRPC {leak}\n")
    (repo / "foundry.toml").write_text(
        f'[rpc_endpoints]\nmainnet = "https://eth-mainnet.g.alchemy.com/v2/{ALCHEMY}"\n')
    (repo / "src" / "V.sol").write_text(
        f"// {leak}\npragma solidity ^0.8.0;\ncontract V {{ uint256 public x; }}\n")
    for cmd in ("scope-recon", "intake"):
        subprocess.run([sys.executable, "-m", "audit_core.cli", cmd, str(repo),
                        "--output-dir", str(out)], capture_output=True, timeout=120)
    written = [p for p in (out / "p0_scoping").rglob("*") if p.is_file()]
    assert any(p.suffix == ".json" for p in written)
    for path in written:
        text = path.read_text(errors="replace")
        for secret in (ALCHEMY, MNEMONIC, PRIVATE_KEY):
            assert secret not in text, f"{secret[:6]}… leaked into {path.name}"


@pytest.mark.parametrize("name", ["a.json", "a.md", "a.sarif", "a.txt", "a.jsonl"])
@pytest.mark.parametrize("writer", [write_text, atomic_write_text])
def test_both_writers_scrub_every_artefact_format(tmp_path, name, writer) -> None:
    _env(tmp_path)
    ar.learn_target(tmp_path, {})
    body = f"key {ALCHEMY} / {MNEMONIC} / 0x{PRIVATE_KEY}"
    text = json.dumps({"note": body}) if "json" in name or "sarif" in name else body
    writer(tmp_path / name, text)
    got = (tmp_path / name).read_text()
    assert "[REDACTED]" in got
    assert not any(s in got for s in (ALCHEMY, MNEMONIC, PRIVATE_KEY))
    if "json" in name or "sarif" in name:
        json.loads(got)


EVIDENCE = [
    SLOT,
    f"implementation slot {SLOT}",
    "tx 0x" + "ab12" * 16,
    "bytes32 constant TYPEHASH = 0x" + "cd34" * 16 + ";",
    "token = abi.decode(_data, (address));",
    "address token = 0x00000000219ab540356cBB839Cbe05303d7705Fa",
    "mapping(bytes32 => bool) secrets; secret = keccak256(abi.encode(msg.sender, n1));",
    "mnemonic: this target does not use one",
    "missing owner check before the vault token transfer call in the fee path here",
]


@pytest.mark.parametrize("text", EVIDENCE)
def test_evidence_is_not_mistaken_for_a_secret(text: str) -> None:
    assert ar.scrub_text(text) == text
    doc = json.dumps({"detail": text, "slot": SLOT, "tokenKey": "balanceOf"}, indent=2)
    assert ar.scrub_artifact(doc, ".json") == doc


@pytest.mark.parametrize("text,secret", [
    (f"private key: 0x{PRIVATE_KEY}", PRIVATE_KEY),
    (f"vm.startBroadcast(0x{PRIVATE_KEY})", PRIVATE_KEY),
    (f"wss://eth.example.io/ws/v3/{ALCHEMY}", ALCHEMY),
    (f"ETHERSCAN_API_KEY={ALCHEMY}", ALCHEMY),
    (f"seed phrase {MNEMONIC}.", MNEMONIC),
])
def test_a_secret_no_env_file_declared_is_still_caught(text: str, secret: str) -> None:
    assert secret not in ar.scrub_text(text)


def test_a_json_field_name_labels_its_value() -> None:
    got = json.loads(ar.scrub_artifact(
        json.dumps({"privateKey": "0x" + PRIVATE_KEY, "slot": SLOT}), ".json"))
    assert got == {"privateKey": "[REDACTED]", "slot": SLOT}


def test_placeholders_and_public_values_are_not_learned() -> None:
    assert ar.secrets_in_env([
        ("API_KEY", "your-key-here"), ("PRIVATE_KEY", "${PK}"), ("TOKEN", "DAI"),
        ("OWNER_KEY", "0x00000000219ab540356cBB839Cbe05303d7705Fa"),
        ("RPC_URL", "http://localhost:8545"), ("PATH", "/usr/bin:/usr/local/bin"),
    ]) == set()


def test_generated_source_is_not_rewritten(tmp_path) -> None:
    code = f"vm.startBroadcast(0x{PRIVATE_KEY});"
    write_text(tmp_path / "T.t.sol", code)
    assert (tmp_path / "T.t.sol").read_text() == code


def test_a_large_artefact_is_scrubbed_quickly() -> None:
    import time

    rows = [{"file": f"src/T{i}.sol", "line": i, "slot": SLOT,
             "description": "token key transfer without a check on the owner secret"}
            for i in range(20_000)]
    started = time.perf_counter()
    ar.scrub_artifact(json.dumps({"rows": rows}, indent=2), ".json")
    assert time.perf_counter() - started < 5


def test_no_module_writes_text_around_the_writer() -> None:
    """The guard. A raw ``.write_text`` is a producer nothing scrubs."""
    raw = []
    for path in SRC.rglob("*.py"):
        if path.name == "artifact_io.py":
            continue
        for node in ast.walk(ast.parse(path.read_text())):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("write_text", "write_bytes")):
                raw.append(f"{path.relative_to(SRC)}:{node.lineno}")
    assert raw == [], "use audit_core.artifact_io.write_text"
