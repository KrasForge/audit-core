"""The Phase-4C shells must not re-write the artifact from the typed model.

`manual_findings._save` persists a key-preserving merge (atomic temp+fsync+
replace). Both the CLI handlers and `mcp_server._write_and_return` then
re-serialized the dataclass return value over that file, so every key outside
the dataclass field set was deleted — including the Phase-5 feedback tags
(`dynamicallyConfirmed`/`tool`/`counterexample`/`method`) that p6 consumes and
any top-level key other than findings/notes — and the atomic replace was
downgraded to a truncating `write_text`. (#2347, #2349)

Existing coverage exercised only the *module* function, which is why it passed:
these drive the real entrypoints.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

_SEEDED = {
    "findings": [{
        "id": "F-001", "title": "Reentrancy", "file": "V.sol", "line": 10,
        "severity": "critical",
        "lineage": ["p3"], "poc": "t.sol",
        "dynamicallyConfirmed": True, "tool": "echidna",
        "counterexample": "seq...", "method": "invariant-fuzz",
    }],
    "notes": "n",
    "auditor": "alice",
}
_UNKNOWN_ROW_KEYS = (
    "lineage", "poc", "dynamicallyConfirmed", "tool", "counterexample", "method",
)


def _seed(tmp_path: Path) -> Path:
    p4 = tmp_path / "audit-output" / "p4_manual_review"
    p4.mkdir(parents=True)
    (p4 / "findings.json").write_text(json.dumps(_SEEDED))
    return p4


def test_mcp_add_finding_preserves_unknown_keys(tmp_path: Path) -> None:
    from audit_core import mcp_server

    p4 = _seed(tmp_path)
    asyncio.run(mcp_server.add_finding(
        repo=str(tmp_path), title="T2", severity="low", description="d2",
    ))
    data = json.loads((p4 / "findings.json").read_text())

    assert "auditor" in data, "a top-level key outside the model was deleted"
    row = next(r for r in data["findings"] if r["id"] == "F-001")
    missing = [k for k in _UNKNOWN_ROW_KEYS if k not in row]
    assert not missing, f"p5 feedback keys destroyed: {missing}"


def test_mcp_add_untested_invariant_preserves_p5_rows(tmp_path: Path) -> None:
    """The untested-invariants case: p5-written rows were blanked to empty
    records because `_rows_to_models` filtered them to the dataclass fields."""
    from audit_core import mcp_server

    p4 = tmp_path / "audit-output" / "p4_manual_review"
    p4.mkdir(parents=True)
    (p4 / "untested-invariants.json").write_text(json.dumps({"invariants": [{
        "property": "sum(balances)==totalSupply", "tool": "echidna",
        "scope": "Vault", "status": "proven",
    }]}))

    asyncio.run(mcp_server.add_untested_invariant(
        repo=str(tmp_path), description="new one", category="accounting",
    ))
    rows = json.loads((p4 / "untested-invariants.json").read_text())["invariants"]
    seeded = [r for r in rows if r.get("property") == "sum(balances)==totalSupply"]
    assert seeded, f"the p5-written row was blanked away: {rows}"
    assert seeded[0]["tool"] == "echidna"
    assert seeded[0]["status"] == "proven"


def test_cli_add_finding_preserves_unknown_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from audit_core.cli import main

    p4 = _seed(tmp_path)
    monkeypatch.setattr("sys.argv", [
        "audit-core", "add-finding", str(tmp_path),
        "--title", "T2", "--severity", "low", "--description", "d2",
    ])
    main()
    data = json.loads((p4 / "findings.json").read_text())

    assert "auditor" in data, "a top-level key outside the model was deleted"
    row = next(r for r in data["findings"] if r["id"] == "F-001")
    missing = [k for k in _UNKNOWN_ROW_KEYS if k not in row]
    assert not missing, f"p5 feedback keys destroyed: {missing}"
