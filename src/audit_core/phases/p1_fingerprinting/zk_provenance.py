"""
Phase 1.9 — ZK Verifier-Key / Ceremony Provenance Harness (taxonomy 16.6)

Mechanical build-and-diff, not a source pattern. Row 16.6 (verifier-key /
trusted-setup mismatch) cannot be found by reading the verifier contract — you
have to *prove* the deployed verifying key corresponds to the audited circuit:

 - VK reproduction: recompile the circuit from source (circom/snarkjs),
   regenerate the verifying key, and diff it against the VK constants embedded
   in the deployed verifier contract. The diff is *domain-aligned* — both sides
   are reduced to the same multiset of normalised field elements, because the
   two digests live in different domains (canonical VK JSON vs. Solidity
   ``uint256`` literals) and could never be byte-equal even for a genuine
   match. Match ⇒ the on-chain VK is the audited circuit's.
 - Ceremony verification: ``snarkjs zkey verify`` over the provided phase-1/
   phase-2 transcript to confirm the trusted setup was performed correctly.

The circom/snarkjs toolchain is usually ABSENT in the sandbox. This harness is
gated on toolchain availability and degrades to "unknown" (never "clean") when
the toolchain or the circuit sources are missing, mirroring the degradation-
provenance guarantee (empty ≠ clean). (#1621)
"""

from __future__ import annotations

import hashlib
import json
import re
import tempfile
from pathlib import Path

from audit_core.models import ZkProvenance
from audit_core.runner import log, result_skip_reason, run, save_raw, which

PHASE = "1.9"

UNKNOWN = "unknown"

# Binaries that make up the ZK reproduction toolchain.
_CIRCUIT_TOOLS = ("circom", "snarkjs")

# uint256 constants embedded in a snarkjs-generated Groth16/Plonk Solidity
# verifier — these encode the verifying key (alpha/beta/gamma/delta + IC points)
# — together with the bare hex/decimal form some hand-written verifiers use.
# Both alternatives are collected in one left-to-right pass, and the
# ``uint256(...)`` branch is tried first at each position so a cast's own literal
# is never counted twice. The bare form used to be an all-or-nothing *fallback*
# that ran only when the cast pattern matched nothing, so one incidental cast
# such as ``bytes32(uint256(1))`` suppressed every real VK constant. (#2935)
_VK_CONST_RE = re.compile(
    r"uint256\s*\(\s*(0x[0-9a-fA-F]+|\d+)\s*\)"
    r"|\b(0x[0-9a-fA-F]{16,}|\d{20,})\b"
)

#: A Groth16/Plonk verifying key is built from ~254-bit field elements, so a
#: constant narrower than this many hex digits is a sentinel or an array index,
#: not key material. Letting ``uint256(1)`` into the digest is how the whole
#: fingerprint collapsed to sha256("1\n") — identical for every verifier. (#2935)
_MIN_VK_HEX_DIGITS = 16


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── toolchain gate ──────────────────────────────────────────────────────────


def toolchain_available(*, skip_tools: bool = False) -> bool:
    """True when the full circom/snarkjs reproduction toolchain is on PATH.

    The non-degraded path recompiles the circuit and regenerates the verifying
    key, which needs both ``circom`` and ``snarkjs``. In a sandbox without them
    this returns False and the harness degrades to "unknown".
    """
    if skip_tools:
        return False
    return all(which(tool) for tool in _CIRCUIT_TOOLS)


# ── VK constant extraction (no toolchain required) ──────────────────────────


def extract_vk_constants(verifier_source: str) -> list[str]:
    """Pull the verifying-key numeric constants out of a verifier contract.

    Normalises every ``uint256(...)`` literal *and* every bare long hex/decimal
    constant to a lowercase hex string with no leading zeros, so decimal- and
    hex-encoded copies of the same key hash identically. Constants too narrow to
    be field elements are dropped — they carry no key material, and admitting
    one let an incidental sentinel stand in for the entire verifying key. (#2935)
    """
    normalised: list[str] = []
    for match in _VK_CONST_RE.finditer(verifier_source):
        tok = match.group(1) or match.group(2)
        try:
            value = int(tok, 16) if tok.lower().startswith("0x") else int(tok)
        except ValueError:
            continue
        hexed = format(value, "x")
        if len(hexed) < _MIN_VK_HEX_DIGITS:
            continue
        normalised.append(hexed)
    return normalised


def _hash_constants(constants: list[str]) -> str:
    """Deterministic SHA-256 over an ordered list of normalised VK constants."""
    h = hashlib.sha256()
    for c in constants:
        h.update(c.encode())
        h.update(b"\n")
    return h.hexdigest()


def deployed_vk_hash(verifier_source: str) -> str:
    """Hash of the VK constants embedded in the deployed verifier contract.

    Returns ``"unknown"`` when no verifying-key constants can be located (e.g.
    the file is not actually a verifier).
    """
    constants = extract_vk_constants(verifier_source)
    if not constants:
        return UNKNOWN
    return _hash_constants(constants)


def vk_json_hash(vk: dict) -> str:
    """Hash of a snarkjs ``verification_key.json``.

    Serialised with sorted keys so the digest is independent of field ordering,
    letting a regenerated key be compared against the deployed one.
    """
    return hashlib.sha256(
        json.dumps(vk, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


# ── match logic (pure — exercised by the fixture tests) ─────────────────────

#: ``vk_alphabeta_12`` is the precomputed e(alpha, beta) pairing result. It is a
#: GT element that snarkjs's Solidity template never embeds, so demanding it on
#: the deployed side would make every genuine match look like a mismatch.
_VK_NON_CONTRACT_KEYS = frozenset({"vk_alphabeta_12"})

#: snarkjs's Solidity verifier templates name their key material distinctively
#: (``alphax``/``IC0x`` for Groth16, ``Qmx``/``S1x`` for Plonk, ``alfa1`` in the
#: pre-0.6 ``VerifyingKey`` template). Seeing one of these is what tells us the
#: contract embeds the *whole* key in the template's own encoding — the
#: precondition for reading a missing element as a substituted key rather than
#: as a quirk of some hand-written verifier. (#3219)
_SNARKJS_VERIFIER_RE = re.compile(r"\b(alphax|alphay|alfa1|IC0x|Qmx|S1x|C0x)\b")

#: Fraction of the regenerated key's field elements that must be *absent* from
#: the deployed verifier before an outright MISMATCH is asserted. A handful of
#: missing elements is far more often an encoding difference (a template storing
#: a negated point, a hand-written verifier) than a substituted key, and a
#: fabricated "the on-chain VK is not the audited circuit's" costs an auditor as
#: much as missing one — so a partial disagreement is reported as unknown *with
#: the exact count in the notes*, and only a wholesale disagreement is a verdict.
_VK_MISMATCH_FRACTION = 0.5


def vk_field_elements(vk: dict) -> list[str]:
    """The verifying key's field elements, normalised like the deployed ones.

    Walks a snarkjs ``verification_key.json`` and collects every numeric leaf
    wide enough to be a field element, normalised to lowercase hex with no
    leading zeros — the *same* normalisation :func:`extract_vk_constants`
    applies to the verifier's ``uint256`` literals, which is what makes the two
    sides comparable at all. The width filter also drops the projective ``"1"``/
    ``"0"`` normaliser coordinates and ``nPublic``, none of which is key
    material. (#3219)
    """
    out: list[str] = []

    def walk(node: object, key: str) -> None:
        if key in _VK_NON_CONTRACT_KEYS:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, k)
        elif isinstance(node, list):
            for v in node:
                walk(v, key)
        elif isinstance(node, str | int) and not isinstance(node, bool):
            try:
                value = int(node)
            except ValueError:
                return
            if value < 0:
                return
            hexed = format(value, "x")
            if len(hexed) >= _MIN_VK_HEX_DIGITS:
                out.append(hexed)

    walk(vk, "")
    return out


def compare_vk(vk: dict, verifier_source: str) -> tuple[bool | str, str]:
    """Diff a regenerated verifying key against the deployed verifier's constants.

    Returns the verdict *and* the note that explains it. This used to compare
    ``regeneratedVkHash`` against ``deployedVkHash``, which is a cross-domain
    compare that can never be equal even for a genuine match — so it was never
    wired into :func:`run_zk_provenance` at all and ``vkMatch`` came back
    ``"unknown"`` on every path, leaving a substituted on-chain verifying key
    (taxonomy 16.6 — the bug this harness exists for) undetected while the CLI
    help and the MCP tool description both promised the diff. The comparison is
    now performed on the shared domain: every field element of the regenerated
    key must be embedded in the deployed verifier. (#3219)

    A full containment is a proof of match — 254-bit field elements do not
    coincide by accident. The negative direction is deliberately narrower: only
    a *wholesale* disagreement in a recognisably snarkjs-generated verifier is
    reported as a mismatch, because a few missing elements is more often a
    different verifier encoding than a substituted key, and a false alarm here
    costs an auditor as much as a miss.
    """
    regenerated = vk_field_elements(vk)
    if not regenerated:
        return UNKNOWN, (
            "The regenerated verifying key exposes no field-element constants to "
            "diff, so the match is unknown, not clean."
        )
    deployed = set(extract_vk_constants(verifier_source))
    if not deployed:
        return UNKNOWN, (
            "VK reproduced from circuit source, but the deployed verifier embeds "
            "no verifying-key constants to diff against, so this is unknown, "
            "not clean."
        )
    missing = [e for e in regenerated if e not in deployed]
    if not missing:
        return True, (
            f"VK reproduced from circuit source: all {len(regenerated)} of its "
            "field elements are embedded in the deployed verifier, so the "
            "on-chain verifying key is the audited circuit's."
        )
    counts = f"{len(missing)} of {len(regenerated)}"
    if (
        len(missing) > _VK_MISMATCH_FRACTION * len(regenerated)
        and _SNARKJS_VERIFIER_RE.search(verifier_source)
    ):
        return False, (
            f"VK MISMATCH: {counts} field elements of the verifying key "
            "regenerated from the circuit source are absent from the deployed "
            "snarkjs verifier, so the on-chain verifying key is not the audited "
            "circuit's (taxonomy 16.6)."
        )
    return UNKNOWN, (
        f"VK reproduced from circuit source; {counts} of its field elements are "
        "not embedded in the deployed verifier. Too few to separate a "
        "substituted key from a different verifier encoding, so the match is "
        "withheld as unknown. Compare the key material by hand."
    )


# ── public-input arity (taxonomy 16.6, the other half) ──────────────────────
#
# `vkMatch` proves the deployed key belongs to this circuit. It cannot see
# whether the verifier reads the right NUMBER of public signals, because the key
# and the signal count are independent: a verifier declaring `uint[3]
# _pubSignals` for a two-signal circuit embeds exactly the audited key and
# passes the diff clean, while accepting a proof over a third input the caller
# supplies freely. (#3707)

#: The verifier's public-signal parameter and its declared width. The name
#: vocabulary is `fiat_shamir_scan._PUBINPUT_RE`'s, extended with the `input` /
#: `_input` the pre-0.6 snarkjs template used, since a verifier deployed years
#: ago is exactly the one nobody re-derives by hand. The type must be a
#: fixed-width `uint` array, so `uint[2] calldata _pA` (a proof point) cannot
#: match on its own — the parameter NAME has to be a public-signal token.
_VERIFIER_PUBINPUT_RE = re.compile(
    r"uint\d*\s*\[\s*(\d+)\s*\]\s*(?:calldata|memory|storage)?\s*"
    r"\b(?:_pubSignals|pubSignals|publicSignals|publicInputs|publicInput"
    r"|publicSignal|instances|_input|input)\b"
)

#: An array dimension the source states as a plain integer. A dimension given as
#: a template parameter (`signal output out[n]`) depends on the instantiation
#: and is NOT resolvable here, which is why the source path refuses to guess.
_LITERAL_DIM_RE = re.compile(r"^\[(\d+)\]$")


def verifier_public_inputs(verifier_source: str) -> int | None:
    """The number of public signals the deployed verifier declares, or None.

    None when no public-signal parameter is found — the verifier may be
    hand-written, or use a name outside the vocabulary — which is "we could not
    tell", never 0.
    """
    m = _VERIFIER_PUBINPUT_RE.search(verifier_source or "")
    if m is None:
        return None
    try:
        return int(m.group(1))
    except ValueError:
        return None


def circuit_public_inputs_from_vk(vk: dict | None) -> int | None:
    """``nPublic`` from a snarkjs verification key — the authoritative count.

    This is the value the proving system itself derived from the circuit, so it
    is preferred over anything read out of source. It is also the field
    :func:`vk_field_elements` deliberately drops as non-key material, which is
    why the two can live side by side without one polluting the other.
    """
    if not isinstance(vk, dict):
        return None
    raw = vk.get("nPublic")
    if isinstance(raw, bool) or not isinstance(raw, int | str):
        return None
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None
    return value if value >= 0 else None


def _flattened_size(dims: str) -> int | None:
    """Element count for a signal's ``[a][b]`` dimensions, or None if unresolvable."""
    if not dims:
        return 1
    total = 1
    for part in re.findall(r"\[[^\]]*\]", dims):
        m = _LITERAL_DIM_RE.match(part.strip())
        if m is None:
            return None  # a parameterised dimension; the size is instantiation-dependent
        total *= int(m.group(1))
    return total


def circuit_public_inputs_from_source(repo: Path) -> int | None:
    """The circuit's public-signal count read from source, or None.

    The fallback for a machine without circom/snarkjs, which is the common case
    — without it this check would report ``unknown`` on nearly every run and
    catch nothing. A Groth16 public-signal vector is the entry template's
    **outputs** followed by the inputs promoted in `component main {public […]}`,
    so the count is the flattened size of both groups.

    Returns None rather than a guess whenever the answer is not certain: no
    resolvable entry template, or any public signal whose array dimension is a
    template parameter rather than a literal. A wrong count here would announce
    a public-input mismatch — one of the most severe ZK findings — about a
    verifier that is correct, which is the #2944 failure in a new place.
    """
    from audit_core.pack_api import PackUnavailable, pack_module
    from audit_core.phases.p1_fingerprinting.fork_delta import (
        gather_circuit_sources,
    )

    sources = gather_circuit_sources(Path(repo))
    if not sources:
        return None
    try:
        circuit = pack_module("circom", "circuit").parse_sources(sources)
    except PackUnavailable:
        # Undecidable without the circuit parser, and `None` is this function's
        # word for that: the caller records the arity as unknown.
        return None
    if circuit.main is None:
        return None
    if len(circuit.mains) > 1:
        # More than one `component main` means the tree holds more than one
        # circuit, and there is no way to know which one the deployed verifier
        # belongs to. Picking either would compare one circuit's arity against
        # another's verifier and report a mismatch that is an artefact of the
        # guess. (#3707)
        return None
    entry = circuit.template_named(circuit.main.template)
    if entry is None:
        return None

    declared = {s.name: s for s in entry.signals}
    counted: list = list(entry.outputs)
    for name in circuit.main.public_signals:
        sig = declared.get(name)
        if sig is None:
            return None  # the public list names something we cannot see
        if sig not in counted:
            counted.append(sig)

    total = 0
    for sig in counted:
        size = _flattened_size(sig.dims)
        if size is None:
            return None
        total += size
    return total


def compare_public_inputs(
    circuit_n: int | None, verifier_n: int | None,
) -> tuple[bool | str, str]:
    """Verdict and note for the circuit-vs-verifier public-signal arity."""
    if circuit_n is None or verifier_n is None:
        missing = "the circuit's" if circuit_n is None else "the verifier's"
        return UNKNOWN, (
            f"Public-input arity undetermined: {missing} public-signal count "
            f"could not be read, so the match is unknown, not clean."
        )
    if circuit_n == verifier_n:
        return True, (
            f"The deployed verifier declares {verifier_n} public signal(s), "
            f"matching the circuit."
        )
    return False, (
        f"PUBLIC-INPUT MISMATCH: the circuit has {circuit_n} public signal(s) "
        f"but the deployed verifier declares {verifier_n}. A verifier reading a "
        f"different number of public signals than the circuit proves accepts a "
        f"proof over inputs the circuit never constrained (taxonomy 16.6)."
    )


# ── source discovery ────────────────────────────────────────────────────────

#: Directories whose contents are vendored, test-only or stand-in material
#: rather than the audited artifact. ``_find_circuit`` already skipped test
#: directories while ``_find_verifier`` and the r1cs/ptau globs skipped only
#: ``node_modules``, so a ``MockVerifier.sol`` could supply the artifact's only
#: VK fingerprint (#2938) and a vendored circomlib transcript could be verified
#: in place of the project's own (#2940). One filter now covers every glob.
_EXCLUDED_DIRS = frozenset({
    "node_modules", "test", "tests", "mock", "mocks", "__mocks__", ".git",
})

#: snarkjs emits ``Groth16Verifier``/``PlonkVerifier``; those carry the VK
#: constants, an ``IVerifier`` interface carries none. (#2938)
_GENERATED_VERIFIER_RE = re.compile(r"^(groth16|plonk|fflonk)", re.I)
_INTERFACE_RE = re.compile(r"^I[A-Z]")


def _rel(repo: Path, path: Path) -> str:
    """*path* relative to the repo root, for logs and notes."""
    try:
        return path.relative_to(repo).as_posix()
    except ValueError:
        return path.name


def _is_excluded(repo: Path, candidate: Path) -> bool:
    """Whether *candidate* is vendored/test/mock material, not the real thing."""
    try:
        parts = candidate.relative_to(repo).parts
    except ValueError:
        return False
    if any(part.lower() in _EXCLUDED_DIRS for part in parts[:-1]):
        return True
    return "mock" in candidate.name.lower()


def _find_circuit(repo: Path, circuit: Path | None) -> Path | None:
    """Locate the circuit source (``*.circom``), preferring an explicit path."""
    if circuit is not None:
        p = circuit if circuit.is_absolute() else repo / circuit
        return p if p.is_file() else None
    for candidate in sorted(repo.rglob("*.circom")):
        if not _is_excluded(repo, candidate):
            return candidate
    return None


def _verifier_rank(path: Path) -> tuple[int, int, str]:
    """Sort key putting the likeliest *deployed* verifier first. (#2938)"""
    return (
        1 if _INTERFACE_RE.match(path.name) else 0,
        0 if _GENERATED_VERIFIER_RE.match(path.name) else 1,
        str(path),
    )


def _verifier_candidates(repo: Path) -> list[Path]:
    """Plausible deployed-verifier contracts, likeliest first. (#2938)"""
    return sorted(
        (c for c in repo.rglob("*erifier*.sol") if not _is_excluded(repo, c)),
        key=_verifier_rank,
    )


def _find_verifier(repo: Path, verifier: Path | None) -> tuple[Path | None, str]:
    """Locate the deployed verifier contract, preferring an explicit path.

    Returns the chosen file *and* a note naming it. This used to take the first
    sorted ``*erifier*.sol`` behind a ``node_modules``-only filter, so
    ``src/mocks/MockVerifier.sol`` (a stub whose ``verifyProof`` returns true)
    sorted ahead of ``src/verifiers/Groth16Verifier.sol`` and the artifact's only
    VK fingerprint described a contract that is never deployed. Mock/test paths
    are excluded, a generated verifier outranks an interface, and the choice
    travels in the notes so a manual cross-check hits the right file. (#2938)
    """
    if verifier is not None:
        p = verifier if verifier.is_absolute() else repo / verifier
        if not p.is_file():
            return None, ""
        return p, f"VK fingerprint taken from {_rel(repo, p)} (explicit)."
    candidates = _verifier_candidates(repo)
    if not candidates:
        return None, ""
    note = f"VK fingerprint taken from {_rel(repo, candidates[0])}."
    if len(candidates) > 1:
        rivals = ", ".join(_rel(repo, c) for c in candidates[1:4])
        note += f" Other verifier candidates not fingerprinted: {rivals}."
    return candidates[0], note


def _find_zkey(repo: Path, zkey: Path | None) -> Path | None:
    """Locate the final proving/verifying key (``*.zkey``) for ceremony verify."""
    if zkey is not None:
        p = zkey if zkey.is_absolute() else repo / zkey
        return p if p.is_file() else None
    for candidate in sorted(repo.rglob("*.zkey")):
        if not _is_excluded(repo, candidate):
            return candidate
    return None


def _resolve_transcript_part(
    repo: Path, pattern: str, near: Path | None
) -> tuple[Path | None, str]:
    """Pick the ceremony-transcript file matching *pattern*, or say why we can't.

    The r1cs/ptau globs used to scan the whole repo with no vendored-path filter
    and take the first sorted hit, so ``node_modules/circomlib/test/smt.r1cs``
    and a bundled ``tiny.ptau`` were handed to ``snarkjs zkey verify`` against
    the project's own zkey — the non-zero exit landed in the artifact as
    ``ceremonyVerified: false``, a false alarm on a sound ceremony. Vendored
    paths are filtered out and a file sitting beside *near* (the resolved zkey)
    wins; a genuinely ambiguous choice returns no path plus a reason rather than
    guessing at which circuit's transcript this is. (#2940)
    """
    candidates = [
        c for c in sorted(repo.rglob(pattern)) if not _is_excluded(repo, c)
    ]
    if not candidates:
        return None, f"no {pattern} outside vendored paths"
    if len(candidates) == 1:
        return candidates[0], ""
    if near is not None:
        beside = [c for c in candidates if c.parent == near.parent]
        if len(beside) == 1:
            return beside[0], ""
    return None, f"{len(candidates)} rival {pattern} files, none beside the zkey"


def _hash_file(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return UNKNOWN


# ── toolchain-gated steps (not exercised in a sandbox) ──────────────────────


def _resolve_final_zkey(
    repo: Path,
    r1cs: Path,
    zkey: Path | None,
    work: Path,
    output_dir: Path | None,
) -> Path | None:
    """Return a Groth16 ``final.zkey`` to export the verifying key from.

    A Groth16 verifying key is fixed by the ceremony's phase-2 contributions
    (gamma/delta), not by the circuit alone, so reproducing the exact on-chain
    VK needs the ceremony's final zkey. We therefore prefer a supplied/discovered
    ``*.zkey``; only when none exists do we fall back to ``snarkjs groth16 setup``
    over a discovered ``*.ptau`` to materialise a ``final.zkey`` (a best-effort
    fresh setup). Returns None when neither a zkey nor a ptau is available, so
    the caller degrades to "unknown" rather than exporting from a file that was
    never created.
    """
    supplied = zkey if zkey is not None else _find_zkey(repo, None)
    if supplied is not None and supplied.is_file():
        return supplied
    # A vendored ``tiny.ptau`` used to win this glob and seed a meaningless
    # fresh setup — and therefore a meaningless regeneratedVkHash. (#2940)
    ptau, why = _resolve_transcript_part(repo, "*.ptau", r1cs)
    if ptau is None:
        _log(f"no final.zkey and no usable ptau for groth16 setup ({why})")
        return None
    _log(f"running groth16 setup from {ptau.name} to materialise final.zkey")
    final_zkey = work / "final.zkey"
    r = run(
        ["snarkjs", "groth16", "setup", str(r1cs), str(ptau), str(final_zkey)],
        cwd=repo, timeout=600,
    )
    save_raw(output_dir, "zk-groth16-setup", (r.stdout or "") + (r.stderr or ""))
    if r.returncode != 0 or not final_zkey.is_file():
        _log("groth16 setup failed, degrading")
        return None
    return final_zkey


def _regenerate_vk(
    repo: Path,
    circuit: Path,
    output_dir: Path | None,
    zkey: Path | None = None,
) -> dict | None:
    """Recompile *circuit* and regenerate its verifying key → the VK document.

    Returns the parsed snarkjs ``verification_key.json`` — the document, not
    just its digest, because the deployed-VK diff has to compare the individual
    field elements (:func:`compare_vk`), which a hash throws away. (#3219)

    The build directory used to be ``(output_dir or repo) / "raw" / "zk-vk"``,
    so a caller with no ``output_dir`` had circom and ``groth16 setup`` write
    the r1cs, the ``_js`` witness generator, ``final.zkey`` and
    ``verification_key.json`` straight into the code under audit — dirtying the
    checkout, shadowing the project's own build outputs, and seeding this
    module's own ``*.r1cs``/``*.ptau`` globs (and later phases' source walks)
    with files the harness itself produced. With no output directory to write
    to, the build now goes to a throwaway temp dir outside the repo. (#3217)
    """
    if output_dir is not None:
        work = output_dir / "raw" / "zk-vk"
        work.mkdir(parents=True, exist_ok=True)
        return _regenerate_vk_in(repo, circuit, output_dir, zkey, work)
    with tempfile.TemporaryDirectory(prefix="audit-core-zk-vk-") as tmp:
        return _regenerate_vk_in(repo, circuit, output_dir, zkey, Path(tmp))


def _regenerate_vk_in(
    repo: Path,
    circuit: Path,
    output_dir: Path | None,
    zkey: Path | None,
    work: Path,
) -> dict | None:
    """:func:`_regenerate_vk` against an already-resolved build directory.

    Recompiles the circuit to an r1cs (confirming the r1cs still matches the
    circuit source), obtains a Groth16 ``final.zkey`` via :func:`_resolve_final_zkey`
    (a supplied/discovered ceremony zkey, else ``groth16 setup`` from a ptau),
    and exports its verifying key. Requires the circom/snarkjs toolchain; returns
    None on any failure — including when no ``final.zkey`` can be produced — so
    the caller degrades to "unknown". This path is gated behind
    :func:`toolchain_available` and is not run in a sandbox without the tools.
    """
    _log(f"recompiling circuit {circuit.name} with circom")
    r1 = run(
        ["circom", str(circuit), "--r1cs", "--wasm", "-o", str(work)],
        cwd=repo, timeout=600,
    )
    save_raw(output_dir, "zk-circom", (r1.stdout or "") + (r1.stderr or ""))
    if r1.returncode != 0:
        _log("circom compilation failed, degrading")
        return None
    r1cs = next(iter(sorted(work.glob("*.r1cs"))), None)
    if r1cs is None:
        _log("circom produced no r1cs, degrading")
        return None
    # A VK can only be exported from a final.zkey; produce or locate one first
    # (the previous code exported from a final.zkey that was never created).
    final_zkey = _resolve_final_zkey(repo, r1cs, zkey, work, output_dir)
    if final_zkey is None:
        return None
    vk_path = work / "verification_key.json"
    r2 = run(
        ["snarkjs", "zkey", "export", "verificationkey",
         str(final_zkey), str(vk_path)],
        cwd=repo, timeout=600,
    )
    save_raw(output_dir, "zk-snarkjs-vk", (r2.stdout or "") + (r2.stderr or ""))
    if r2.returncode != 0 or not vk_path.is_file():
        _log("snarkjs VK export failed, degrading")
        return None
    try:
        vk = json.loads(vk_path.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    return vk if isinstance(vk, dict) else None


def _verify_ceremony(repo: Path, zkey: Path, output_dir: Path | None) -> bool | str:
    """Verify the trusted-setup transcript with ``snarkjs zkey verify``.

    Returns a bool once verified, else ``"unknown"``. Requires the toolchain and
    a transcript (r1cs + ptau + zkey) that actually belongs to this circuit;
    degrades to "unknown" otherwise — including when the transcript files cannot
    be identified unambiguously (#2940) and when the run never produced a verdict
    at all (#2944).
    """
    r1cs, why_r1cs = _resolve_transcript_part(repo, "*.r1cs", zkey)
    ptau, why_ptau = _resolve_transcript_part(repo, "*.ptau", zkey)
    if r1cs is None or ptau is None:
        reasons = "; ".join(w for w in (why_r1cs, why_ptau) if w)
        _log(f"ceremony transcript unusable ({reasons}), verdict unknown")
        return UNKNOWN
    r = run(
        ["snarkjs", "zkey", "verify", str(r1cs), str(ptau), str(zkey)],
        cwd=repo, timeout=600,
    )
    save_raw(output_dir, "zk-ceremony-verify", (r.stdout or "") + (r.stderr or ""))
    # A timeout (rc 124 — routine for a multi-million-constraint circuit), an
    # unrunnable binary (rc 127) or a refused unsandboxed run is an
    # infrastructure failure, not a verdict. Mapping those to False announced
    # "the trusted setup did NOT verify" — one of the most severe ZK findings —
    # about a ceremony that was never actually checked. (#2944)
    skipped = result_skip_reason(r)
    if skipped:
        _log(f"ceremony verification did not complete ({skipped}), verdict unknown")
        return UNKNOWN
    if r.returncode != 0:
        return False
    # A zero exit is necessary but not sufficient: snarkjs prints "ZKey Ok" only
    # when the transcript actually verifies, so require the marker (the trailing
    # ``or r.returncode == 0`` here was dead — it is always True at this point).
    return "ZKey Ok" in (r.stdout or "")


# ── orchestrator ────────────────────────────────────────────────────────────


def _with_source_notes(prov: ZkProvenance, extra: list[str]) -> ZkProvenance:
    """Append *which files* the harness fingerprinted to the notes.

    A reader of ``deployedVkHash`` cannot otherwise tell which ``*erifier*.sol``
    produced it — and fingerprinting the wrong one is exactly the failure the
    candidate ranking guards against, so the choice has to be auditable. (#2938)
    """
    if extra:
        prov.notes = " ".join(part for part in [prov.notes, *extra] if part)
    return prov


def run_zk_provenance(
    repo: Path,
    *,
    circuit: Path | None = None,
    verifier: Path | None = None,
    zkey: Path | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> ZkProvenance:
    """Phase 1.9 — ZK verifier-key / ceremony provenance → ZkProvenance.

    Extracts the deployed VK hash from the verifier contract and (when the
    toolchain and circuit sources are present) regenerates the verifying key to
    diff against it, plus verifies the setup ceremony. Degrades to "unknown"
    when the toolchain or circuit sources are absent — never "clean".
    """
    _log("starting ZK verifier-key / ceremony provenance check")
    prov = ZkProvenance()
    source_notes: list[str] = []

    # ── deployed VK (source-only, no toolchain) ─────────────────────────────
    verifier_path, verifier_note = _find_verifier(repo, verifier)
    if verifier_note:
        source_notes.append(verifier_note)
    # Kept for the domain-aligned diff below: the verdict needs the verifier's
    # individual constants, which deployedVkHash has already thrown away. (#3219)
    verifier_src = ""
    if verifier_path is not None:
        try:
            verifier_src = verifier_path.read_text(errors="replace")
        except OSError:
            verifier_src = ""
        prov.deployedVkHash = deployed_vk_hash(verifier_src)
        _log(f"deployed verifier: {verifier_path.name} vkHash={prov.deployedVkHash[:12]}")
    else:
        _log("no deployed verifier contract found")

    # ── circuit source hash (source-only, no toolchain) ─────────────────────
    circuit_path = _find_circuit(repo, circuit)
    if circuit_path is not None:
        prov.circuitHash = _hash_file(circuit_path)
        _log(f"circuit: {circuit_path.name} hash={prov.circuitHash[:12]}")

    # ── public-input arity (source-only, no toolchain) ──────────────────────
    # Both sides are readable from source, so this half of 16.6 is decided
    # before the toolchain gate rather than behind it. The VK's own nPublic
    # overrides the source-derived count further down when a key was
    # regenerated, since that is what the proving system itself derived.
    prov.verifierPublicInputs = verifier_public_inputs(verifier_src)
    prov.circuitPublicInputs = circuit_public_inputs_from_source(repo)

    # ── toolchain gate ──────────────────────────────────────────────────────
    toolchain = toolchain_available(skip_tools=skip_tools)
    if not toolchain or circuit_path is None:
        prov.degraded = True
        prov.vkMatch = UNKNOWN
        prov.ceremonyVerified = UNKNOWN
        reasons: list[str] = []
        if not toolchain:
            reasons.append("circom/snarkjs toolchain absent")
        if circuit_path is None:
            reasons.append("circuit sources absent")
        prov.notes = (
            "VK reproduction degraded (" + "; ".join(reasons) + "). "
            "Match is UNKNOWN, not clean: wire the circom/snarkjs toolchain into "
            "the environment and provide the circuit sources to prove provenance."
        )
        # The arity check needs no toolchain, so a degraded run still carries
        # whatever verdict it reached rather than reporting unknown for both
        # halves of 16.6 when only one of them was actually blocked.
        prov.publicInputMatch, arity_note = compare_public_inputs(
            prov.circuitPublicInputs, prov.verifierPublicInputs)
        source_notes.append(arity_note)
        _log(f"degraded: {'; '.join(reasons)}")
        return _with_source_notes(prov, source_notes)

    # ── non-degraded path (needs toolchain — not run in a sandbox) ──────────
    # Discover the ceremony zkey first: the VK is exported from a final.zkey, so
    # the same key feeds both reproduction and ceremony verification.
    zkey_path = _find_zkey(repo, zkey)
    regenerated_vk = _regenerate_vk(repo, circuit_path, output_dir, zkey_path)
    prov.regeneratedVkHash = (
        vk_json_hash(regenerated_vk) if regenerated_vk is not None else UNKNOWN
    )

    if zkey_path is not None:
        prov.ceremonyVerified = _verify_ceremony(repo, zkey_path, output_dir)
    else:
        prov.ceremonyVerified = UNKNOWN

    prov.degraded = regenerated_vk is None
    if prov.degraded:
        prov.vkMatch = UNKNOWN
        prov.notes = (
            "VK regeneration failed despite an available toolchain. Treat as "
            "unknown, not clean."
        )
    else:
        # The diff the module docstring, the CLI help and the MCP tool
        # description all promise. It used to be skipped entirely — vkMatch was
        # assigned UNKNOWN on this branch too — because the only comparator
        # available (compare_vk over the two hashes) was cross-domain and would
        # have reported a spurious MISMATCH for a genuine match. Both sides are
        # now reduced to the same normalised field-element domain first, so the
        # verdict is real: a substituted on-chain verifying key is what this
        # Phase-1.9 harness exists to catch. (#3219)
        prov.vkMatch, prov.notes = compare_vk(regenerated_vk or {}, verifier_src)

    # The regenerated key states nPublic outright, so it supersedes the
    # source-derived count whenever one was produced.
    from_vk = circuit_public_inputs_from_vk(regenerated_vk)
    if from_vk is not None:
        prov.circuitPublicInputs = from_vk
    prov.publicInputMatch, arity_note = compare_public_inputs(
        prov.circuitPublicInputs, prov.verifierPublicInputs)
    source_notes.append(arity_note)

    _log(
        f"done: vkMatch={prov.vkMatch} ceremonyVerified={prov.ceremonyVerified} "
        f"publicInputMatch={prov.publicInputMatch}")
    return _with_source_notes(prov, source_notes)
