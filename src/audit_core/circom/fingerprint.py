"""Phase 1 for the Circom pack — what the circuit IS.

Recovers the structure a reviewer needs before reading constraints: which
templates exist and their signal interface, which one `component main`
instantiates and which of its inputs the verifier is handed, the include graph,
the pragma'd language version, and the ceremony artefacts sitting in the tree.

The ceremony inventory is a *surface* record, not a verdict. Whether the
deployed verifying key corresponds to this circuit is Phase 1.9's
`zk_provenance`, which reproduces the key and diffs it; naming the files here
tells a reviewer whether that check has anything to work with. (#3706)
"""

from __future__ import annotations

from pathlib import Path

from audit_core.circom.circuit import parse_sources
from audit_core.circom.source import load_circuits

#: Ceremony / build artefacts worth inventorying, by glob.
_CEREMONY_GLOBS = {"zkey": "*.zkey", "ptau": "*.ptau", "r1cs": "*.r1cs"}


def _ceremony_artefacts(circuit_dir: Path) -> dict[str, list[str]]:
    """Ceremony files present in the tree, excluding vendored/test copies."""
    from audit_core.phases.p1_fingerprinting.zk_provenance import _is_excluded

    out: dict[str, list[str]] = {}
    for kind, pattern in _CEREMONY_GLOBS.items():
        found: list[str] = []
        for path in sorted(circuit_dir.rglob(pattern)):
            if _is_excluded(circuit_dir, path):
                continue
            try:
                found.append(str(path.relative_to(circuit_dir)))
            except ValueError:
                continue
        out[kind] = found
    return out


def run_fingerprint(circuit_dir: Path) -> dict:
    """Phase 1 — fingerprint the circuit tree at *circuit_dir*."""
    circuit_dir = Path(circuit_dir).resolve()
    sources = load_circuits(circuit_dir)
    circuit = parse_sources([(sf.path, sf.text) for sf in sources])

    counts = {"input": 0, "output": 0, "intermediate": 0}
    for tmpl in circuit.templates:
        for sig in tmpl.signals:
            if sig.kind in counts:
                counts[sig.kind] += 1

    public: list[str] = list(circuit.main.public_signals) if circuit.main else []
    # An entry template's OUTPUTS are public to the verifier whether or not they
    # are named in `public [...]` — that list only promotes *inputs*. Recording
    # only the list would understate the public surface, which is the one thing
    # this section exists to state.
    if circuit.main is not None:
        entry = circuit.template_named(circuit.main.template)
        if entry is not None:
            public.extend(s.name for s in entry.outputs if s.name not in public)

    notes = ""
    if not sources:
        notes = (
            "No *.circom source was found outside vendored, test and mock "
            "paths, so this fingerprint describes nothing. It is unknown, not "
            "circuit-free."
        )
    elif circuit.main is None:
        notes = (
            "No `component main` was found in the analysed sources, so the "
            "entry template and its public-input surface are unknown. This is "
            "normal for a library of templates, and means the public-signal "
            "checks have nothing to bind against."
        )

    return {
        "pack": "circom",
        "circuitDir": str(circuit_dir),
        "pragmas": circuit.pragmas,
        "includes": circuit.includes,
        "templates": [t.to_dict() for t in circuit.templates],
        "functions": sorted(set(circuit.functions)),
        "main": circuit.main.to_dict() if circuit.main else None,
        "signalCounts": counts,
        "publicSignals": public,
        "ceremonyArtefacts": _ceremony_artefacts(circuit_dir),
        "sourceFiles": len(sources),
        "notes": notes,
    }
