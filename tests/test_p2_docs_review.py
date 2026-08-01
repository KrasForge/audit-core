"""Guards for the Phase-2 reference prose that a run is actually driven from.

`docs/phases/p2-threat-modeling.md`, `docs/mcp-reference.md`,
`docs/cli-reference.md` and `docs/artifacts.md` are hand-maintained, and every
one of them carries claims an agent acts on directly: how large the `p2` gate
is (the completeness contract is enforced against that list), which fields an
`invariants.json` entry actually has, and which tools record a `skippedReason`.
All four had drifted from the source of truth. These pin them against the live
registry the way `test_p0_docs_review.py` pins the Phase-0 page.
"""

from __future__ import annotations

import dataclasses
import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_P2_DOC = _ROOT / "docs" / "phases" / "p2-threat-modeling.md"
_MCP_REF = _ROOT / "docs" / "mcp-reference.md"
_CLI_REF = _ROOT / "docs" / "cli-reference.md"
_ARTIFACTS = _ROOT / "docs" / "artifacts.md"


def _p2_gated_tools() -> set[str]:
    """The tools `set_phase("p2")` actually leaves visible."""
    from audit_core import mcp_server

    return {name for name, groups in mcp_server._GROUP_MAP.items() if "p2" in groups}


def test_p2_doc_tool_count_and_table_cover_the_whole_gate() -> None:
    # The page said "17 tools" and its table never named `attack_scenarios`,
    # `expected_policies`, `message_catalog` or `cross_instance_invariants`,
    # while telling the reader `set_phase("p2")` narrows the surface to exactly
    # that set. An agent honouring the completeness contract off this page
    # closed the phase with four registered tools unrun and unrecorded —
    # including the one that feeds the p4 spec-conformance lane. (#2540)
    tools = _p2_gated_tools()
    text = _P2_DOC.read_text(encoding="utf-8")

    # The bold is prose; the NUMBER is the claim this guard checks.
    stated = re.search(r"The p2 surface is (?:\*\*)?(\d+) tools(?:\*\*)?", text)
    assert stated, "the p2 doc lost its 'The p2 surface is **N tools**' claim"
    assert int(stated.group(1)) == len(tools), (
        f"docs/phases/p2-threat-modeling.md states {stated.group(1)} p2 tools but "
        f"{len(tools)} are registered in the p2 gating group"
    )

    missing = sorted(t for t in tools if f"`{t}`" not in text)
    assert not missing, (
        f"p2-gated tools absent from the p2 doc's tool tables: {missing}"
    )


def test_mcp_reference_p2_heading_count_matches_the_gate() -> None:
    # The `p2` subsection carries a hard-written tool count in its heading; it
    # is the number an agent cross-checks the phase doc against, so pin it to
    # the live registry rather than to a literal that drifts. (#2541)
    tools = _p2_gated_tools()
    heading = re.search(
        r"^### `p2`[ ]?[—:] Threat modeling \((\d+)\)$",
        _MCP_REF.read_text(encoding="utf-8"),
        re.M,
    )
    assert heading, "docs/mcp-reference.md lost its '### `p2` — Threat modeling (N)' heading"
    assert int(heading.group(1)) == len(tools), (
        f"docs/mcp-reference.md says the p2 group holds {heading.group(1)} tools but "
        f"{len(tools)} are registered"
    )


def test_p2_artifacts_all_have_a_documented_schema() -> None:
    # `expected-policies.json`, `message-catalog.json` and
    # `cross-instance-invariants.json` are written by registered p2 tools and
    # backed by real `_Artefact` models, yet appeared nowhere in
    # docs/artifacts.md — so an agent reading a p2 output (or a p4 lane
    # consuming `expected-policies.json`) had no field-level schema at all.
    # (#2541)
    from audit_core.mcp_server import _ARTIFACT_MAP

    tools = _p2_gated_tools()
    text = _ARTIFACTS.read_text(encoding="utf-8")
    expected = {
        f"{tool.replace('_', '-')}.json"
        for tool in tools
        if _ARTIFACT_MAP.get(f"{tool.replace('_', '-')}.json", ("",))[0]
        == "p2_threat_modeling"
    }
    assert expected, "no p2 tool round-trips to a registered artifact filename"
    missing = sorted(name for name in expected if f"`{name}`" not in text)
    assert not missing, (
        f"p2 artifacts with no schema in docs/artifacts.md: {missing}"
    )


def test_docs_do_not_advertise_an_invariant_status_field() -> None:
    # Four sites claimed each `invariants.json` entry is flagged
    # `stated`/`inferred`/`broken`/`untested`. `InvariantEntry` has no such
    # field, so the documented p5 hand-off — filter the untested ones — yields
    # a KeyError or, with `.get`, an empty fuzz-target list on a target with
    # dozens of invariants. The real untested tracking is p4's
    # `untested-invariants.json`. (#2542)
    from audit_core.models import InvariantEntry

    fields = {f.name for f in dataclasses.fields(InvariantEntry)}
    assert "status" not in fields, (
        "InvariantEntry grew a `status` field — restore the status vocabulary in "
        "the p2 docs and re-point the Phase-5 hand-off at invariants.json"
    )

    pattern = re.compile(r"stated\s*/\s*inferred|tested/untested flag", re.I)
    for doc in (_P2_DOC, _CLI_REF):
        offenders = [
            f"{doc.name}:{n}: {line.strip()}"
            for n, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), 1)
            if pattern.search(line) and "no " not in line.lower()
        ]
        assert not offenders, (
            "docs still advertise an InvariantEntry status vocabulary that does not "
            f"exist: {offenders}"
        )

    assert "untested-invariants.json" in _P2_DOC.read_text(encoding="utf-8"), (
        "the p2 doc must name p4_manual_review/untested-invariants.json as the real "
        "untested hand-off to Phase 5"
    )


def test_p2_doc_does_not_credit_threat_tooling_with_a_skipped_reason() -> None:
    # The Gotchas section said `threat_tooling` "no-ops with a `skippedReason`
    # if threagile/pytm aren't installed". It never does — `ThreatModel` has no
    # such field and the runners just log and return empty — so a
    # `threat-model.json` thinned by a missing binary reads as a clean run,
    # which is exactly the "empty ≠ clean" trap. (#2558)
    from audit_core.models import ThreatModel

    module = (
        _ROOT / "src" / "audit_core" / "phases" / "p2_threat_modeling"
        / "threat_tooling.py"
    ).read_text(encoding="utf-8")
    emits_marker = "skippedReason" in module and any(
        f.name == "skippedReason" for f in dataclasses.fields(ThreatModel)
    )

    text = _P2_DOC.read_text(encoding="utf-8")
    claim = re.search(
        r"`threat_tooling`[^.]*no-ops? with a `skippedReason`", text, re.S,
    )
    assert emits_marker or not claim, (
        "the p2 doc claims threat_tooling emits a `skippedReason`, but neither the "
        "producer nor ThreatModel has one"
    )
    if not emits_marker:
        assert "tools_report" in text, (
            "with no `skippedReason` to surface, the p2 doc must tell the reader to "
            "reconcile threagile/pytm against tools_report"
        )
