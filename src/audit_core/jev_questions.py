"""Typed-decision questions that more than one phase consumes. (#3710)

A question asked about the same state by two phases has to be asked ONCE, with
one wording, or the two phases can disagree about the same file and nothing
says which one is right. That was the defect the survey found three times over:
p0 ``select_solidity_files``, p1 ``_classify_sol_files`` and p3
``drop_out_of_scope_findings`` each decided "is this file the audited code" with
their own heuristic, and p0 ``scan_upgrade_patterns`` and p1 ``UPGRADE_PATTERNS``
reported different upgrade models for one checkout
(``docs/jev-integration.md`` rows 0.1, 0.2, 1.1, 1.4).

So the question, the state it is asked about and the consumer string it is
recorded under live here, and every phase calls :func:`ask_file_facts`. The
request cache is keyed on (state, questions, model) and the decision id on
(state, question, consumer), so the second phase to ask gets the first phase's
answer back for free and records it under the *same* decision id: one decision,
two consumers.

Every definition in this module is self-contained so other phases can add their
own shared questions beside these without touching them.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from audit_core import jev
from audit_core.jev import Noul

# ── 0.2 / 1.1: is this file the audited target code ─────────────────────────

#: Row 0.2 of docs/jev-integration.md, shared by row 1.1 (and row 3.3).
IN_SCOPE_FILE = Noul(
    "Is this file audited target code rather than test, mock, vendored or "
    "generated code?",
    true="the file is part of the audited target's own code",
    false="the file is a test, a mock, vendored third-party code, or generated",
)

# ── 0.1 / 1.4: upgrade families ─────────────────────────────────────────────

#: Row 0.1's nine families, in p0 ``scope_recon._UPGRADE_PATTERNS`` report
#: order, with the description each Noul names. The labels are p0's, so the
#: model answer lands in the same ``upgradeModel`` vocabulary on both phases.
UPGRADE_FAMILIES: dict[str, str] = {
    "UUPS": "a UUPS (ERC-1822) upgradeable implementation, i.e. an "
            "upgradeTo/_authorizeUpgrade hook on the implementation itself",
    "TransparentProxy": "a transparent upgradeable proxy or its ProxyAdmin",
    "Beacon": "a beacon proxy or an upgradeable beacon",
    "Diamond": "an EIP-2535 diamond (diamondCut, facets, loupe)",
    "MinimalProxy": "EIP-1167 minimal-proxy clones of an implementation",
    "MetaProxy": "ERC-3448 meta-proxies",
    "ERC1967Storage": "ERC-1967 implementation/admin/beacon storage slots",
    "NamespacedStorage": "ERC-7201 namespaced storage kept for upgrade safety",
    "MutableImplementation": "a hand-rolled proxy whose implementation address "
                             "an account can replace",
}


def upgrade_family_question(family: str) -> Noul:
    """Row 0.1's per-family Noul. One wording, built from :data:`UPGRADE_FAMILIES`."""
    return Noul(
        f"Does this contract implement or depend on {family}: "
        f"{UPGRADE_FAMILIES[family]}? Mentioning it in a comment, or a bare "
        f"Initializable base with no proxy, does not count.",
    )


#: The upgrade-surface claim values, identical to p0's
#: ``scope_recon.UPGRADE_SURFACE_*`` constants.
SURFACE_DETECTED = "detected"
SURFACE_NONE_FOUND = "none-found"
SURFACE_UNKNOWN = "unknown"

# ── 1.8 / 2.9 / 4.2: can an unprivileged caller reach the state write ──────

#: Row 1.8 of docs/jev-integration.md, read by rows 2.9 (leaf feasibility) and
#: 4.2 (guarded by what) through the decision id p1 records in actors.json.
UNPRIVILEGED_REACH = Noul(
    "Can an unprivileged caller reach the state write in this function body? "
    "Count a guard wherever it is written: a modifier, an inline check on "
    "msg.sender, a call to an internal guard helper, a role library, or a "
    "record keyed on the caller. A pause check is not access control.",
    true="any caller can reach the state write",
    false="only a privileged or specific caller can reach the state write",
)


def unprivileged_reach_consumer(listing: str, function: str) -> str:
    """The consumer row 1.8's answer is recorded under, per listed function."""
    return f"p1_fingerprinting/actors.json#{listing}.{function}"


# ── the shared per-file request ─────────────────────────────────────────────

#: The consumer each shared answer is recorded under. It names every artifact
#: field the answer feeds, so the decision id is the same whichever phase asks
#: first.
IN_SCOPE_CONSUMER = (
    "p0_scoping/scope.json#inScope;p1_fingerprinting/fingerprint.json#scope.contracts")
UPGRADE_CONSUMER = (
    "p0_scoping/scope.json#upgradeModel;p1_fingerprinting/fingerprint.json#upgradeModel")


def file_questions() -> dict[str, Noul]:
    """Every shared question about one source file, in one request."""
    qs: dict[str, Noul] = {"inScope": IN_SCOPE_FILE}
    for fam in UPGRADE_FAMILIES:
        qs[f"upgrade.{fam}"] = upgrade_family_question(fam)
    return qs


def file_consumers() -> dict[str, str]:
    out = {"inScope": IN_SCOPE_CONSUMER}
    for fam in UPGRADE_FAMILIES:
        out[f"upgrade.{fam}"] = f"{UPGRADE_CONSUMER}.{fam}"
    return out


def file_state(repo: Path | str, rel: str) -> dict:
    """The state the shared per-file questions are asked about.

    The path and the whole file. The path is part of the evidence (a file under
    ``test/`` is more often a test) but it is not the answer: the regression the
    question exists for is audited source living under ``test/``. Over the cap
    the client refuses rather than truncates.
    """
    path = Path(repo) / rel
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {"file": rel, "skippedReason": f"{rel} could not be read."}
    return {"file": rel, "source": text}


def ask_file_facts(
    repo: Path | str,
    rels: Iterable[str],
    *,
    output_dir: Path | str | None,
    phase: str,
) -> dict[str, jev.JevResult]:
    """The shared per-file answers for every path in *rels*.

    Off (no key) returns ``{}`` without reading a file. A file whose state
    could not be assembled is absent from the result, which every consumer
    reads as "no answer", never as "no".
    """
    if not jev.enabled():
        return {}
    rels = list(dict.fromkeys(rels))
    states = [(r, file_state(repo, r)) for r in rels]
    states = [(r, s) for r, s in states if "skippedReason" not in s]
    qs = file_questions()
    cons = file_consumers()
    results = jev.ask_many([(s, qs, cons) for _r, s in states],
                           output_dir=output_dir, phase=phase)
    return {r: res for (r, _s), res in zip(states, results, strict=True) if res}


def upgrade_claim(
    answers: Mapping[str, jev.JevResult],
) -> tuple[list[str], str, dict[str, Any]]:
    """``(families, surface, records)`` from the per-file upgrade answers.

    A family is detected when any file answers it ``yes``. The surface is
    ``none-found`` only when every file answered every family ``no``; any
    unknown answer with nothing detected is ``unknown``, never the more
    probable ``none-found``, because "empty is not clean" holds for a model
    answer too. ``records`` maps family to the decision records that decided
    it (the ``yes`` files when detected, else every file's answer).
    """
    families: list[str] = []
    records: dict[str, Any] = {}
    any_unknown = not answers
    for fam in UPGRADE_FAMILIES:
        name = f"upgrade.{fam}"
        yes: dict[str, dict] = {}
        for rel, res in answers.items():
            a = res.get(name)
            state = jev.noul_state(a)
            if state == "yes" and a is not None:
                yes[rel] = a.record()
            elif state == "unknown":
                any_unknown = True
        if yes:
            families.append(fam)
            records[fam] = yes
    if families:
        surface = SURFACE_DETECTED
    elif any_unknown:
        surface = SURFACE_UNKNOWN
    else:
        surface = SURFACE_NONE_FOUND
    return families, surface, records
