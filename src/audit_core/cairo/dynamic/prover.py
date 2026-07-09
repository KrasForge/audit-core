"""Cairo / Starknet formal & bounded-verification layer (p5).

Turn the Cairo p2 threat-model invariants
(:mod:`audit_core.cairo.threat_model`) into runnable **property harnesses** that
a formal / bounded-verification backend can discharge. Each invariant becomes a
starknet-foundry (``snforge``) ``#[test]`` / ``#[fuzzer]`` property whose body
``assert``\\s the invariant, with ``// TODO`` fill-ins for the auditor:

* ``felt-arith-bounds``      -> a fuzz property that value math stays within
  u256 / felt252 bounds (no field-prime wrap, range-checked casts);
* ``storage-layout-stable``  -> storage layout survives a ``replace_class``
  upgrade (no var moves address or changes type);
* ``message-nonce-monotonic``-> an L1->L2 message replay nonce advances
  monotonically (a message cannot be replayed);
* ``no-unauthorized-replace-class`` -> ``replace_class`` stays behind an
  owner / upgrader authorization gate.

:func:`run_prover` writes the harnesses under ``<output>/cairo/prover/`` and
wraps execution (``snforge test`` today, a formal backend tomorrow) with
graceful degradation: when the toolchain is absent it returns
``{"available": false, ...}`` instead of failing. The ``cairo-prover.json``
payload it returns is persisted by the CLI alongside the other pack artefacts.
"""

from __future__ import annotations

import shutil
from pathlib import Path

from audit_core.cairo import taxonomy
from audit_core.cairo.dynamic.run import parse_failures
from audit_core.cairo.findings import Finding
from audit_core.cairo.fingerprint import run_fingerprint
from audit_core.cairo.toolspec import ToolSpec, register_tool
from audit_core.runner import run

_DEFAULT_OUTPUT_DIR = "audit-output"
_PROVER_SUBDIR = "prover"
_BACKEND = "snforge"
_DETECTOR = "cairo.prover"

register_tool(ToolSpec(
    name="cairo-prover",
    binary="snforge",
    purpose="Bounded / property verification of Cairo p2 invariants (snforge backend)",
    install_hint="see https://foundry-rs.github.io/starknet-foundry",
))


def _safe_ident(name: str) -> str:
    return "".join(c if c.isalnum() or c == "_" else "_" for c in name)


# ── property recipe per invariant ────────────────────────────────────────────
#
# Keyed by the p2 invariant ``id`` (see
# :func:`audit_core.cairo.threat_model._build_invariants`); invariants whose id
# is unknown fall back by taxonomy ``category`` and finally to
# ``_DEFAULT_PROPERTY``. ``kind`` is ``fuzzer`` for a property driven by fuzzed
# inputs, else ``test`` for a deterministic bounded check. ``body`` lines are
# emitted verbatim inside the test function.

_PROPERTIES: dict[str, dict] = {
    "felt-arith-bounds": {
        "property": "value arithmetic stays within u256 / felt252 bounds",
        "kind": "fuzzer",
        "params": "a: u256, b: u256",
        "body": [
            "// Property: value math never wraps u256 or the felt252 field prime,",
            "//           and every felt->sized-int cast is range-checked.",
            "// TODO: deploy the contract and route (a, b) through its value-math",
            "//       entrypoint instead of the local add below.",
            "let sum = a + b; // snforge aborts on u256 overflow, proving the bound",
            "assert(sum >= a, 'u256 add wrapped');",
            "assert(sum >= b, 'u256 add wrapped');",
        ],
    },
    "storage-layout-stable": {
        "property": "storage layout survives a replace_class upgrade",
        "kind": "test",
        "params": "",
        "body": [
            "// Property: no storage var moves address or changes type across a",
            "//           replace_class upgrade, so state survives the class swap.",
            "// TODO: deploy v1, write a sentinel into each storage var, then",
            "//       replace_class to v2 and re-read every slot.",
            "//   let before = dispatcher.read_state();",
            "//   dispatcher.upgrade(v2_class_hash);",
            "//   let after = dispatcher.read_state();",
            "//   assert(before == after, 'storage layout drifted');",
            "assert(true, 'storage-layout harness not filled in');",
        ],
    },
    "message-nonce-monotonic": {
        "property": "L1->L2 message nonce advances monotonically (no replay)",
        "kind": "test",
        "params": "",
        "body": [
            "// Property: each L1->L2 message is consumed exactly once; the replay",
            "//           nonce / processed marker advances monotonically.",
            "// TODO: deliver the same L1->L2 payload to the l1_handler twice.",
            "//   let credited_once = dispatcher.balance_of(user);",
            "//   handle_message(payload); // second, replayed delivery",
            "//   let credited_twice = dispatcher.balance_of(user);",
            "//   assert(credited_once == credited_twice, 'message replayed');",
            "assert(true, 'message-nonce harness not filled in');",
        ],
    },
    "no-unauthorized-replace-class": {
        "property": "replace_class stays behind an owner / upgrader gate",
        "kind": "test",
        "params": "",
        "body": [
            "// Property: replace_class is only reachable behind an owner /",
            "//           upgrader authorization gate.",
            "// TODO: call the upgrade entrypoint from a non-owner attacker and",
            "//       assert it panics (the class was NOT replaced).",
            "//   start_cheat_caller_address(contract_address, attacker);",
            "//   let ok = dispatcher.upgrade(attacker_class_hash); // expect panic",
            "//   assert(!ok, 'unauthorized replace_class succeeded');",
            "assert(true, 'replace_class-auth harness not filled in');",
        ],
    },
}

_CATEGORY_TO_PROPERTY: dict[str, str] = {
    "felt-overflow": "felt-arith-bounds",
    "storage-collision": "storage-layout-stable",
    "l1l2-message-replay": "message-nonce-monotonic",
    "upgrade-authority": "no-unauthorized-replace-class",
}

_DEFAULT_PROPERTY: dict = {
    "property": "the stated invariant holds under bounded inputs",
    "kind": "test",
    "params": "",
    "body": [
        "// Property: the p2 invariant above holds.",
        "// TODO: encode the invariant as a bounded / fuzzed snforge property.",
        "assert(true, 'invariant harness not filled in');",
    ],
}


def _recipe(inv: dict) -> dict:
    inv_id = str(inv.get("id") or "")
    if inv_id in _PROPERTIES:
        return _PROPERTIES[inv_id]
    category = str(inv.get("category") or "")
    mapped = _CATEGORY_TO_PROPERTY.get(category)
    if mapped is not None:
        return _PROPERTIES[mapped]
    return _DEFAULT_PROPERTY


_HEADER = (
    "// Auto-generated starknet-foundry (snforge) property harness for the\n"
    "// Cairo p2 invariant `{inv_id}` ({category}, {severity}) - {title}.\n"
    "//\n"
    "// Invariant: {statement}\n"
    "// Property:  {property}\n"
    "//\n"
    "// Fill in every `// TODO`, then run: snforge test {test_name}\n\n"
    "use snforge_std::{{\n"
    "    declare, ContractClassTrait, DeclareResultTrait,\n"
    "    start_cheat_caller_address, stop_cheat_caller_address,\n"
    "}};\n"
    "use starknet::{{ContractAddress, ClassHash, contract_address_const}};\n\n"
)


def _render_harness(inv: dict) -> str:
    inv_id = str(inv.get("id") or "invariant")
    recipe = _recipe(inv)
    cat = taxonomy.CATEGORIES.get(str(inv.get("category") or ""))
    safe_id = _safe_ident(inv_id) or "invariant"
    test_name = f"prop_{safe_id}"
    attr = "#[test]\n#[fuzzer]\n" if recipe["kind"] == "fuzzer" else "#[test]\n"
    params = recipe["params"]

    header = _HEADER.format(
        inv_id=inv_id,
        category=inv.get("category") or "?",
        severity=inv.get("severity") or (cat.default_severity if cat else "info"),
        title=cat.title if cat is not None else (inv.get("category") or inv_id),
        statement=inv.get("statement") or "(no statement)",
        property=recipe["property"],
        test_name=test_name,
    )
    body = "\n".join(f"    {line}" for line in recipe["body"])
    return f"{header}{attr}fn {test_name}({params}) {{\n{body}\n}}\n"


def generate_property_harnesses(invariants: list[dict]) -> dict[str, str]:
    """Return a mapping of harness file name -> Cairo source, one per invariant.

    Each p2 invariant is turned into an assertion-based snforge property
    (``#[test]`` / ``#[fuzzer]`` + ``assert``) with ``// TODO`` fill-ins.
    Invariants whose ``applies`` flag is explicitly ``false`` are skipped, so a
    structurally-irrelevant invariant does not emit a harness.
    """
    harnesses: dict[str, str] = {}
    for inv in invariants:
        if not isinstance(inv, dict):
            continue
        if inv.get("applies") is False:
            continue
        inv_id = _safe_ident(str(inv.get("id") or "invariant")) or "invariant"
        harnesses[f"prop_{inv_id}.cairo"] = _render_harness(inv)
    return harnesses


def _to_findings(failures: list[dict]) -> list[dict]:
    return [
        Finding(
            detector=_DETECTOR,
            category="external-finding",
            severity="high",
            confidence=0.7,
            message=f"property violated - {f['kind']}: {f['message']}",
        ).to_dict()
        for f in failures
    ]


def run_prover(
    program_dir: Path,
    *,
    invariants: list[dict] | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    timeout: int = 900,
) -> dict:
    """Build the Cairo p5 ``cairo-prover.json`` payload for *program_dir*.

    Generates property harnesses from *invariants* (loaded from the p2 threat
    model when ``None``), writes them under ``<output>/cairo/prover/``, and wraps
    ``snforge test`` execution with graceful degradation: when the toolchain is
    absent, or ``--skip-tools`` is set, the payload carries ``available: false``
    and no findings instead of failing.

    Returns ``{protocol, network, framework, backend, available, ran, ok,
    skippedReason, harnesses, harnessesGenerated, findings}``.
    """
    program_dir = Path(program_dir).resolve()
    if invariants is None:
        from audit_core.cairo.threat_model import run_threat_model

        invariants = list(run_threat_model(program_dir).get("invariants") or [])

    fp = run_fingerprint(program_dir)
    protocol = fp.get("protocol") or program_dir.name

    sources = generate_property_harnesses(invariants)

    prover_dir: Path | None = None
    if output_dir is not None:
        prover_dir = (output_dir / "cairo" / _PROVER_SUBDIR).resolve()
        prover_dir.mkdir(parents=True, exist_ok=True)

    harnesses: list[dict] = []
    inv_by_id = {_safe_ident(str(i.get("id") or "")): i for i in invariants
                 if isinstance(i, dict)}
    for name, content in sources.items():
        inv = inv_by_id.get(name[len("prop_"):-len(".cairo")], {})
        recipe = _recipe(inv)
        if prover_dir is not None:
            (prover_dir / name).write_text(content)
        harnesses.append({
            "invariant": inv.get("id", ""),
            "category": inv.get("category", ""),
            "property": recipe["property"],
            "kind": recipe["kind"],
            "file": f"cairo/{_PROVER_SUBDIR}/{name}",
        })

    result: dict = {
        "protocol": protocol,
        "network": "starknet",
        "framework": "starknet-foundry",
        "backend": _BACKEND,
        "available": False,
        "ran": False,
        "ok": False,
        "skippedReason": "",
        "harnesses": harnesses,
        "harnessesGenerated": len(harnesses),
        "findings": [],
    }

    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
        return result
    if shutil.which(_BACKEND) is None:
        result["skippedReason"] = f"{_BACKEND} not found on PATH"
        return result

    result["available"] = True
    cwd = prover_dir if prover_dir is not None else program_dir
    proc = run([_BACKEND, "test"], cwd=cwd, timeout=timeout)
    failures = parse_failures((proc.stdout or "") + "\n" + (proc.stderr or ""))
    result["ran"] = True
    result["ok"] = proc.returncode == 0 and not failures
    result["findings"] = _to_findings(failures)
    return result
