"""Phase 0's typed-model (Jev) consumers, rows 0.1 to 0.15. (#3712)

Every row is tested three ways: the no-key path writes what it always wrote
(no ``jev`` map, no ``jev-decisions.json``), a stubbed answer fills the field
with its decision id and keeps the heuristic beside it, and the row's offline
acceptance bullets. The bench bullets (golden-corpus agreement, thresholds)
need a keyed run and are not faked here.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core import jev
from audit_core.jev import StubTransport


def _w(root: Path, rel: str, text: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def _no_jev(obj) -> None:
    assert '"jev"' not in json.dumps(obj), "a run without the key grew a jev map"


def _ids_resolve(root: Path) -> None:
    errors = [i for i in jev.validation_issues(root) if i[0] == "error"]
    assert errors == [], errors


def _state_text(state) -> str:
    return json.dumps(state, sort_keys=True)


# ── 0.1 / 0.2: scope_recon upgrade families and in-scope selection ──────────


def _recon_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    _w(repo, "foundry.toml", "[profile.default]\n")
    # The regex reads the comment and calls this UUPS.
    _w(repo, "src/Vault.sol",
       "// not UUPSUpgradeable, see docs\ncontract Vault { uint x; function f() external { x = 1; } }\n")
    # A hand-rolled EIP-1167 factory the regex vocabulary does not name.
    _w(repo, "src/Factory.sol",
       "contract Factory { function make() external returns (address a) { "
       "assembly { a := create(0, 0, 0x37) } } }\n")
    # Audited code that happens to live under test/.
    _w(repo, "test/Core.sol", "contract Core { function g() external {} }\n")
    _w(repo, "test/Core.t.sol", "contract CoreTest { function testG() public {} }\n")
    return repo


def _recon_answers(name, q, state):
    text = _state_text(state)
    if name == "inScope":
        if "test/Core.sol" in text:
            return 0.95
        if "Core.t.sol" in text:
            return 0.05
        return 0.9
    if name == "UUPS":
        return 0.05
    if name == "MinimalProxy":
        return 0.92 if "Factory" in text else 0.05
    if q.get("type") == "noul":
        return 0.05
    return None


def test_recon_no_key_writes_no_jev(tmp_path):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    repo = _recon_repo(tmp_path)
    out = tmp_path / "out" / "p0_scoping"
    scope = run_scope_recon(repo, output_dir=out, skip_tools=True)
    d = scope.to_dict()
    _no_jev(d)
    assert d["upgradeModel"] == "UUPS" and d["upgradeSurface"] == "detected"
    assert "test/Core.sol" not in d["inScope"]
    assert not (tmp_path / "out" / jev.DECISIONS_FILE).exists()


def test_recon_in_scope_and_upgrade_answers(tmp_path):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    repo = _recon_repo(tmp_path)
    out = tmp_path / "out" / "p0_scoping"
    with jev.override_transport(StubTransport(_recon_answers)):
        scope = run_scope_recon(repo, output_dir=out, skip_tools=True)
    d = scope.to_dict()
    # 0.2: audited source under test/ is in scope; the test file is not.
    assert "test/Core.sol" in d["inScope"]
    assert "test/Core.t.sol" not in d["inScope"]
    files = d["jev"]["inScope"]["files"]
    assert files["test/Core.sol"]["heuristicValue"] == "out"
    assert files["test/Core.sol"]["value"] == "in"
    assert jev.is_decision_id(files["test/Core.sol"]["jevDecisionId"])
    assert "test/Core.sol" not in d["outOfScope"]
    # 0.1: the comment no longer reads as UUPS, the clone factory is found.
    assert d["upgradeModel"] == "MinimalProxy"
    assert d["upgradeSurface"] == "detected"
    ann = d["jev"]["upgradeModel"]
    assert ann["heuristicValue"] == "UUPS"
    assert ann["families"]["MinimalProxy"]["value"] == "yes"
    assert d["jev"]["upgradeSurface"]["heuristicValue"] == "detected"
    _ids_resolve(tmp_path / "out")


def test_recon_answer_is_stable_across_runs(tmp_path):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    repo = _recon_repo(tmp_path)
    outs = []
    with jev.override_transport(StubTransport(_recon_answers)):
        for i in range(2):
            out = tmp_path / f"out{i}" / "p0_scoping"
            outs.append(json.dumps(run_scope_recon(repo, output_dir=out,
                                                   skip_tools=True).to_dict(),
                                   sort_keys=True))
    assert outs[0] == outs[1]


def test_upgrade_three_states():
    from audit_core.phases.p0_scoping.scope_recon import (
        UPGRADE_SURFACE_NONE_FOUND,
        UPGRADE_SURFACE_UNKNOWN,
        apply_upgrade_answers,
    )

    def ans(p):
        return jev.JevAnswer("x", "noul", p, p, {}, None, "m", "d", "JEV-000000000001")

    fams = ("UUPS", "TransparentProxy", "Beacon", "Diamond", "MinimalProxy", "MetaProxy",
            "ERC1967Storage", "NamespacedStorage", "MutableImplementation")
    low = {"A.sol": {f: ans(0.05) for f in fams}}
    model, surface, _ = apply_upgrade_answers(("", "none-found"), False, low, ["A.sol"])
    assert (model, surface) == ("", UPGRADE_SURFACE_NONE_FOUND)
    # Uncertain everywhere: unknown, never the more probable "none-found".
    mid = {"A.sol": {f: ans(0.4) for f in fams}}
    model, surface, _ = apply_upgrade_answers(("", "none-found"), False, mid, ["A.sol"])
    assert (model, surface) == ("", UPGRADE_SURFACE_UNKNOWN)
    # An unanswered file cannot support none-found.
    model, surface, _ = apply_upgrade_answers(("", "none-found"), False, low,
                                              ["A.sol", "B.sol"])
    assert surface == UPGRADE_SURFACE_UNKNOWN
    # The uncertain band keeps a family the regex found.
    mid_uups = {"A.sol": {**{f: ans(0.05) for f in fams}, "UUPS": ans(0.4)}}
    model, surface, _ = apply_upgrade_answers(("UUPS, InitializerBased", "detected"), True,
                                              mid_uups, ["A.sol"])
    assert (model, surface) == ("UUPS, InitializerBased", "detected")


def test_in_scope_pins_and_never_empties():
    from audit_core.phases.p0_scoping.scope_recon import apply_in_scope_answers

    def ans(p):
        return jev.JevAnswer("inScope", "noul", p, p, {}, None, "m", "d", "JEV-000000000002")

    in_files = ["src/A.sol", "src/B.sol"]
    new_in, _, ann, _ = apply_in_scope_answers(
        in_files, [], {"src/A.sol": ans(0.05), "src/B.sol": ans(0.05)})
    assert new_in == in_files and "notApplied" in ann
    new_in, new_out, ann, undecided = apply_in_scope_answers(
        in_files, ["test/C.sol"],
        {"src/A.sol": ans(0.05), "src/B.sol": ans(0.5), "test/C.sol": ans(0.9)},
        pinned={"test/C.sol"})
    assert new_in == ["src/B.sol"]
    assert undecided == ["src/B.sol"]
    assert "test/C.sol" in new_out and ann["files"]["test/C.sol"]["pinned"]


# ── 0.3: prior-audit report detection ───────────────────────────────────────


def _audit_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    _w(repo, "audits/2024-01-trailofbits.md", "# Trail of Bits\nSecurity assessment of X.\n")
    # A design doc under a generic dir, named like an audit (#2702).
    _w(repo, "security/audit-plan.md", "# How we plan to get audited\nDesign notes.\n")
    # An erc4626 doc the old `c4` hint matched.
    _w(repo, "reports/erc4626-security-review.md", "# Findings\nCode4rena contest report.\n")
    return repo


def _audit_answers(name, q, state):
    text = _state_text(state)
    if name == "auditReport":
        return 0.05 if "audit-plan" in text else 0.9
    if name == "firm":
        return "Code4rena" if "erc4626" in text else "Trail of Bits"
    return None


def test_previous_audits_no_key_unchanged(tmp_path):
    from audit_core.phases.p0_scoping.scope_recon import detect_previous_audits

    repo = _audit_repo(tmp_path)
    entries = detect_previous_audits(repo)
    paths = sorted(e.reportPath for e in entries)
    assert "security/audit-plan.md" in paths  # the filename filter's verdict
    assert all(not e.jev for e in entries)


def test_previous_audits_typed(tmp_path):
    from audit_core.phases.p0_scoping import jev_p0
    from audit_core.phases.p0_scoping.scope_recon import ScopeArtefact, _jev_previous_audits

    repo = _audit_repo(tmp_path)
    scope = ScopeArtefact()
    with jev.override_transport(StubTransport(_audit_answers)):
        with jev_p0.session(tmp_path / "out" / "p0_scoping") as js:
            entries = _jev_previous_audits(js, repo, scope)
    by = {e.reportPath: e for e in entries}
    assert "security/audit-plan.md" not in by  # #2702: the design doc is dropped
    assert scope.jev["previousAudits"]["dropped"][0]["reportPath"] == "security/audit-plan.md"
    tob = by["audits/2024-01-trailofbits.md"]
    assert tob.auditor == "Trail of Bits" and tob.date == "2024-01"
    assert tob.jev["report"]["heuristicValue"] is True
    # The first page names the firm; the filename's (absent) firm is kept beside it.
    c4 = by["reports/erc4626-security-review.md"]
    assert c4.auditor == "Code4rena"
    assert c4.jev["auditor"]["heuristicValue"] == ""
    _ids_resolve(tmp_path / "out")


def test_low_confidence_firm_is_unknown_not_the_top_label():
    from audit_core.phases.p0_scoping.scope_recon import (
        PreviousAuditEntry,
        apply_audit_report_answers,
    )

    rep = jev.JevAnswer("auditReport", "noul", 0.9, 0.9, {}, None, "m", "d", "JEV-000000000003")
    firm = jev.JevAnswer("firm", "choice", "Zellic", 0.4, {"Zellic": 0.4}, 0.4, "m", "d",
                         "JEV-000000000004")
    kept, _ = apply_audit_report_answers(
        [(PreviousAuditEntry(auditor="Spearbit", reportPath="a.md"), True)], [(rep, firm)])
    assert kept[0].auditor == "Spearbit"
    assert kept[0].jev["auditor"]["value"] == "unknown"


# ── 0.4: README link is a prior-audit report ────────────────────────────────


def _link_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    _w(repo, "README.md",
       "# P\n## Audits\nWe were audited by Coinspect. Report "
       "[here](https://example.com/Coinspect-Audit.pdf).\n"
       "Also see [the badge](https://img.shields.io/badge.svg) and "
       "[our blog](https://blog.example.com/audit-process).\n")
    return repo


def test_linked_audits_no_key_unchanged(tmp_path):
    from audit_core.phases.p0_scoping.prior_audits import detect_linked_audits

    urls = [e.url for e in detect_linked_audits(_link_repo(tmp_path))]
    assert urls == ["https://example.com/Coinspect-Audit.pdf",
                    "https://blog.example.com/audit-process"]


def test_linked_audits_typed(tmp_path):
    from audit_core.phases.p0_scoping import jev_p0
    from audit_core.phases.p0_scoping.scope_recon import ScopeArtefact, _jev_linked_audits

    def fn(name, q, state):
        href = state.get("href", "")
        return 0.95 if "Coinspect" in href else 0.5 if "blog" in href else 0.05

    scope = ScopeArtefact()
    with jev.override_transport(StubTransport(fn)):
        with jev_p0.session(tmp_path / "out" / "p0_scoping") as js:
            entries = _jev_linked_audits(js, _link_repo(tmp_path), scope)
    assert [e.url for e in entries] == ["https://example.com/Coinspect-Audit.pdf"]
    assert entries[0].jev["report"]["heuristicValue"] is True
    # The blog post was in the unknown band: left out and said so.
    assert "https://blog.example.com/audit-process" in scope.notes
    dropped = {d["url"]: d for d in scope.jev["previousAudits"]["dropped"]}
    assert dropped["https://blog.example.com/audit-process"]["value"] == "unknown"
    _ids_resolve(tmp_path / "out")


# ── 0.5: prior-report row severity and status ───────────────────────────────

_TABLE_ID_TITLE_RISK_FIXED = """\
Id       Title                                   Risk      Fixed
TEM-1    Reentrancy in withdraw                  High      Fixed
TEM-2    Missing event                           Low       Acknowledged
"""
_TABLE_SEVERITY_FIRST = """\
Severity   Status   Finding
TEM-3      Oracle price can be stale             see below
Status: resolved in PR #12. Severity: Medium.
"""
_TABLE_PROSE = """\
Findings
TEM-4      Rounding in favour of the user
The team acknowledged this and will not fix it. We rate it informational.
"""


def _row_answers(name, q, state):
    fld, rid = name.split(":", 1)
    return {("severity", "TEM-3"): "medium", ("status", "TEM-3"): "fixed",
            ("severity", "TEM-4"): "informational", ("status", "TEM-4"): "acknowledged",
            ("severity", "TEM-1"): "low", ("status", "TEM-1"): "acknowledged",
            }.get((fld, rid), "unknown")


@pytest.mark.parametrize("text,expected", [
    (_TABLE_ID_TITLE_RISK_FIXED, {"TEM-1": ("high", "fixed"), "TEM-2": ("low", "acknowledged")}),
    (_TABLE_SEVERITY_FIRST, {"TEM-3": ("medium", "fixed")}),
    (_TABLE_PROSE, {"TEM-4": ("informational", "acknowledged")}),
])
def test_report_rows_three_layouts(text, expected):
    from audit_core.phases.p0_scoping.prior_audits import (
        classify_report_rows,
        parse_report_findings,
    )

    rows = parse_report_findings(text, "https://r")
    with jev.override_transport(StubTransport(_row_answers)):
        classify_report_rows(jev.session(None, phase="p0"), text, rows, "https://r")
    got = {r.id: (r.severity, r.status) for r in rows}
    assert got == expected
    for r in rows:
        assert "heuristicValue" in r.jev["severity"]


def test_report_rows_current_layout_unchanged_and_no_key():
    from audit_core.phases.p0_scoping.prior_audits import (
        classify_report_rows,
        parse_report_findings,
    )

    rows = parse_report_findings(_TABLE_ID_TITLE_RISK_FIXED, "u")
    before = [(r.severity, r.status) for r in rows]
    classify_report_rows(jev.session(None, phase="p0"), _TABLE_ID_TITLE_RISK_FIXED, rows, "u")
    assert [(r.severity, r.status) for r in rows] == before
    assert all(not r.jev for r in rows)


def test_report_row_low_confidence_fills_nothing():
    from audit_core.phases.p0_scoping.prior_audits import (
        classify_report_rows,
        parse_report_findings,
    )

    rows = parse_report_findings(_TABLE_PROSE, "u")
    low = {"type": "choice", "choice": "high", "confidence": 0.3,
           "probabilities": {"high": 0.3}}
    with jev.override_transport(StubTransport(lambda n, q, s: low)):
        classify_report_rows(jev.session(None, phase="p0"), _TABLE_PROSE, rows, "u")
    assert rows[0].severity == "" and rows[0].jev["severity"]["value"] == "unknown"


# ── 0.6: sponsor-declared known issues ──────────────────────────────────────

_KNOWN_README = """\
# P
### Known Issues
- The admin can pause withdrawals indefinitely, which is accepted.
- See [docs](https://d)
- Please look closely at the oracle integration and report anything odd.
## Scope
"""


def test_known_issues_no_key_unchanged(tmp_path):
    from audit_core.phases.p0_scoping.scope_recon import detect_known_issues

    repo = tmp_path / "repo"
    _w(repo, "README.md", _KNOWN_README)
    titles = [e.title for e in detect_known_issues(repo)]
    # The length gate keeps the nav link and the request to look closely.
    assert len(titles) == 3


def test_known_issues_typed(tmp_path):
    from audit_core.phases.p0_scoping import jev_p0
    from audit_core.phases.p0_scoping.scope_recon import (
        _jev_known_issue_reader,
        detect_known_issues,
    )

    repo = tmp_path / "repo"
    _w(repo, "README.md", _KNOWN_README)

    def fn(name, q, state):
        return 0.9 if "pause" in state["sentence"] else 0.1

    with jev.override_transport(StubTransport(fn)):
        with jev_p0.session(tmp_path / "out" / "p0_scoping") as js:
            entries = detect_known_issues(repo, sections=_jev_known_issue_reader(js))
    assert [e.id for e in entries] == ["known-issues-1"]
    e = entries[0]
    # #3008: no invented severity, the section-derived id.
    assert e.severity == "" and e.jev["declared"]["heuristicValue"] is True
    _ids_resolve(tmp_path / "out")


# ── 0.7 / 0.8: protocol type and the math-heavy flag ────────────────────────


def _profile_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    # A basket read as a vault by the regex (#3410): deposit/withdraw/shares.
    _w(repo, "src/Basket.sol",
       "contract Basket { function deposit(uint a) external {} "
       "function withdraw(uint s) external {} function totalAssets() external view returns (uint) {} "
       "function rebalance(address[] calldata tokens) external {} }\n")
    # English "pairing" in a comment, no crypto code.
    _w(repo, "src/Pairs.sol", "// repairing the accounting, pairing users\n"
       "contract Pairs { function f() external {} }\n")
    return repo


def test_profile_no_key_unchanged(tmp_path):
    from audit_core.phases.p0_scoping.target_profile import run_target_profile

    repo = _profile_repo(tmp_path)
    prof = run_target_profile(repo, {"inScope": ["src/Basket.sol", "src/Pairs.sol"]},
                              output_dir=tmp_path / "out" / "p0_scoping")
    _no_jev(prof.to_dict())
    assert not (tmp_path / "out" / jev.DECISIONS_FILE).exists()


def test_profile_typed(tmp_path):
    from audit_core.phases.p0_scoping.target_profile import (
        detect_protocol_type,
        run_target_profile,
    )

    repo = _profile_repo(tmp_path)
    scope = {"inScope": ["src/Basket.sol", "src/Pairs.sol"]}
    heuristic = detect_protocol_type(repo, scope)

    def fn(name, q, state):
        if name == "protocolType":
            labels = [lb for lb in q["criteria"] if lb not in ("other", heuristic)]
            return next((lb for lb in labels if "basket" in lb or "index" in lb), labels[0])
        return 0.05

    with jev.override_transport(StubTransport(fn)):
        prof = run_target_profile(repo, scope, output_dir=tmp_path / "out" / "p0_scoping")
    d = prof.to_dict()
    assert d["jev"]["protocolType"]["heuristicValue"] == heuristic
    assert d["protocolType"] == d["jev"]["protocolType"]["value"] != heuristic
    assert d["priorityObjectives"]
    # 0.8: no crypto code, confidently: the flag is false and each contract answered.
    sel = d["selection"]
    assert sel["zkOrMathHeavy"] is False
    assert set(sel["jev"]["zkOrMathHeavy"]["contracts"]) == {"src/Basket.sol", "src/Pairs.sol"}
    rec = {r["id"]: r for r in jev.load_decisions(tmp_path / "out")}
    assert rec[d["jev"]["protocolType"]["jevDecisionId"]]["probabilities"]
    _ids_resolve(tmp_path / "out")


def test_protocol_type_low_confidence_keeps_regex_and_records_limitation():
    from audit_core.phases.p0_scoping.target_profile import apply_protocol_type_answer

    ans = jev.JevAnswer("protocolType", "choice", "amm", 0.4, {"amm": 0.4}, 0.4, "m", "d",
                        "JEV-000000000005")
    value, stamp, limit = apply_protocol_type_answer("vault", ans)
    assert value == "vault" and stamp["value"] == "unknown" and "vault" in limit


def test_math_heavy_bands():
    from audit_core.phases.p0_scoping.target_profile import apply_math_heavy_answers

    def ans(p):
        return jev.JevAnswer("mathHeavy", "noul", p, p, {}, None, "m", "d", "JEV-000000000006")

    assert apply_math_heavy_answers(False, {"a": ans(0.9), "b": ans(0.1)})[0] is True
    assert apply_math_heavy_answers(True, {"a": ans(0.1)})[0] is False
    value, _, limit = apply_math_heavy_answers(True, {"a": ans(0.5)})
    assert value is True and limit


# ── 0.9: segment complexity tier ────────────────────────────────────────────


def _effort_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    _w(repo, "src/core/Plain.sol",
       "contract Plain { uint x; function f() external { x = 1; } }\n")
    # A ZK-verifier NAME the keyword ladder reads as x3.0 novel crypto, with
    # no cryptography in the code.
    _w(repo, "src/zk/Groth16Verifier.sol",
       "contract Groth16Verifier { function g() external {} }\n")
    return repo


def test_effort_no_key_unchanged(tmp_path):
    from audit_core.phases.p0_scoping.effort_estimation import run_effort_estimate

    est = run_effort_estimate(_effort_repo(tmp_path), {},
                              output_dir=tmp_path / "out" / "p0_scoping")
    _no_jev(est.to_dict())


def test_effort_typed(tmp_path):
    from audit_core.phases.p0_scoping.effort_estimation import run_effort_estimate

    repo = _effort_repo(tmp_path)
    plain = run_effort_estimate(repo, {}).to_dict()
    with jev.override_transport(StubTransport(lambda n, q, s: 1)):  # "standard"
        est = run_effort_estimate(repo, {}, output_dir=tmp_path / "out" / "p0_scoping")
    d = est.to_dict()
    segs = {s["name"]: s for s in d["segments"]}
    before = {s["name"]: s for s in plain["segments"]}
    # Plain code: the Score agrees with the keyword tier, so nothing changes.
    assert segs["core"]["multiplier"] == before["core"]["multiplier"]
    assert segs["core"]["jev"]["complexityTier"]["applied"] is False
    # The x3.0 verifier name is graded from the code instead.
    assert before["zk"]["multiplier"] == 3.0
    assert segs["zk"]["multiplier"] == 1.0 and segs["zk"]["complexityTier"] == "standard"
    assert segs["zk"]["jev"]["complexityTier"]["heuristicValue"]["multiplier"] == 3.0
    assert d["reviewDaysTotal"] < plain["reviewDaysTotal"]
    _ids_resolve(tmp_path / "out")


def test_segment_low_confidence_keeps_keyword_tier():
    from audit_core.models import EffortSegment
    from audit_core.phases.p0_scoping.effort_estimation import apply_segment_tier

    seg = EffortSegment(name="zk", nsloc=10, complexityTier="very-complex", multiplier=3.0,
                        factors=["novel-crypto-zk"])
    ans = jev.JevAnswer("tier", "score", 1.0, None, {"0": 0.2, "1": 0.4, "2": 0.2, "3": 0.2},
                        0.4, "m", "d", "JEV-000000000007")
    limit = apply_segment_tier(seg, ans, [])
    assert seg.multiplier == 3.0 and limit and seg.jev["complexityTier"]["value"] == "unknown"


# ── 0.10: vendored-dep diff security relevance (advisory) ───────────────────


def test_vendored_security_advisory(monkeypatch, tmp_path):
    from audit_core.models import VendoredDep
    from audit_core.phases.p0_scoping import jev_p0, provenance_check

    diffs = {
        "lib/oz-comments": "-// old comment\n+// new comment\n",
        "lib/oz-guard": "-    function withdraw() external nonReentrant {\n"
                        "+    function withdraw() external {\n",
    }
    monkeypatch.setattr(provenance_check, "_vendored_diff", lambda repo, p: (diffs[p], ""))
    deps = [VendoredDep(path=p, locallyModified=True, diffSummary=" M x.sol") for p in diffs]
    before = [(d.path, d.locallyModified, d.diffSummary) for d in deps]

    def fn(name, q, state):
        return 0.9 if "nonReentrant" in state["diff"] else 0.1

    with jev.override_transport(StubTransport(fn)):
        with jev_p0.session(tmp_path / "out" / "p0_scoping") as js:
            provenance_check._jev_vendored_security(js, tmp_path, {}, deps)
    assert [(d.path, d.locallyModified, d.diffSummary) for d in deps] == before
    by = {d.path: d.jev["securityRelevant"] for d in deps}
    assert by["lib/oz-comments"]["value"] == "no"
    assert by["lib/oz-guard"]["value"] == "yes"
    assert all(v["advisory"] for v in by.values())
    _ids_resolve(tmp_path / "out")


def test_vendored_security_no_key_is_not_asked(monkeypatch, tmp_path):
    from audit_core.models import VendoredDep
    from audit_core.phases.p0_scoping import provenance_check

    dep = VendoredDep(path="lib/x", locallyModified=True, diffSummary=" M a.sol")
    monkeypatch.setattr(provenance_check, "_is_git_worktree", lambda repo: True)
    monkeypatch.setattr(provenance_check, "check_vendored_deps",
                        lambda repo, degraded=None: [dep])

    def boom(*_a, **_k):
        raise AssertionError("no diff is read without the key")

    monkeypatch.setattr(provenance_check, "_vendored_diff", boom)
    prov = provenance_check.run_provenance_check(
        tmp_path, {}, output_dir=tmp_path / "out" / "p0_scoping", skip_tools=True)
    _no_jev(prov.to_dict())


# ── 0.11: address-kind pre-classification ───────────────────────────────────


def _deploy_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    _w(repo, "src/Vault.sol", "contract Vault { function f() external {} }\n")
    _w(repo, "broadcast/Deploy.s.sol/1/run-latest.json", json.dumps({
        "chain": 1, "transactions": [
            {"contractAddress": "0x" + "11" * 20, "contractName": "ERC1967Proxy",
             "transactionType": "CREATE", "arguments": ["0x" + "22" * 20, "0x"]},
            {"contractAddress": "0x" + "22" * 20, "contractName": "Vault",
             "transactionType": "CREATE"},
        ]}))
    return repo


def test_deployment_no_key_unchanged(tmp_path):
    from audit_core.phases.p0_scoping.deployment_enumeration import run_deployment_set

    d = run_deployment_set(_deploy_repo(tmp_path), {},
                           output_dir=tmp_path / "out" / "p0_scoping").to_dict()
    _no_jev(d)
    assert all(": classify (proxy/factory/singleton) via RPC" in u for u in d["unresolved"])


def test_deployment_preclassified(tmp_path):
    from audit_core.phases.p0_scoping.deployment_enumeration import run_deployment_set

    def fn(name, q, state):
        return "proxy" if "ERC1967Proxy" in _state_text(state) else "singleton"

    with jev.override_transport(StubTransport(fn)):
        d = run_deployment_set(_deploy_repo(tmp_path), {},
                               output_dir=tmp_path / "out" / "p0_scoping").to_dict()
    inst = {i["address"]: i for c in d["chains"] for i in c["instances"]}
    proxy = inst["0x" + "11" * 20]
    assert proxy["kind"] == "proxy" and proxy["jev"]["kind"]["preClassification"]
    assert jev.is_decision_id(proxy["jev"]["kind"]["jevDecisionId"])
    assert inst["0x" + "22" * 20]["kind"] == "singleton"
    # The RPC lead is kept, reworded.
    assert len(d["unresolved"]) == 2
    assert all("confirm via RPC" in u for u in d["unresolved"])
    _ids_resolve(tmp_path / "out")


def test_measured_kind_wins_over_preclassification():
    from audit_core.models import ContractInstance
    from audit_core.phases.p0_scoping.deployment_enumeration import apply_address_kinds

    inst = ContractInstance(address="0x" + "33" * 20, kind="beacon")
    apply_address_kinds([inst], {id(inst): ("singleton", {"jevDecisionId": "JEV-000000000008"})})
    assert inst.kind == "beacon" and inst.jev["kind"]["applied"] is False


# ── 0.12: dependency include / exclude / review ─────────────────────────────


def _deps_repo(tmp_path: Path) -> tuple[Path, dict]:
    repo = tmp_path / "repo"
    _w(repo, "src/A.sol", 'import "solmate/tokens/ERC20.sol";\ncontract A {}\n')
    _w(repo, "lib/solmate/src/tokens/ERC20.sol", "contract ERC20 {}\n")
    _w(repo, "lib/unused/src/X.sol", "contract X {}\n")
    scope = {"inScope": ["src/A.sol"], "dependencies": [
        {"name": "solmate", "type": "git-submodule"},
        {"name": "unused", "type": "git-submodule"}]}
    return repo, scope


def test_dependencies_no_key_unchanged(tmp_path):
    from audit_core.phases.p0_scoping.semi_automated_scoping import run_semi_automated_scoping

    repo, scope = _deps_repo(tmp_path)
    d = run_semi_automated_scoping(repo, scope,
                                   output_dir=tmp_path / "out" / "p0_scoping").to_dict()
    _no_jev(d)


def test_dependencies_typed(tmp_path):
    from audit_core.phases.p0_scoping.semi_automated_scoping import run_semi_automated_scoping

    repo, scope = _deps_repo(tmp_path)
    base = {r["name"]: r["recommendation"] for r in run_semi_automated_scoping(
        repo, scope).to_dict()["dependencyReconciliation"]}
    assert "review" in base.values() and "exclude" in base.values()

    def fn(name, q, state):
        return "include" if name == "recommendation" else "well-known-library"

    with jev.override_transport(StubTransport(fn)):
        d = run_semi_automated_scoping(repo, scope,
                                       output_dir=tmp_path / "out" / "p0_scoping").to_dict()
    rows = {r["name"]: r for r in d["dependencyReconciliation"]}
    for name, rec in base.items():
        row = rows[name]
        assert row["jev"]["recommendation"]["heuristicValue"]["recommendation"] == rec
        assert row["jev"]["reasonLabel"]["value"] == "well-known-library"
        # What the substring test resolves stays resolved; only `review` moves.
        assert row["recommendation"] == (rec if rec != "review" else "include")
    _ids_resolve(tmp_path / "out")


# ── 0.13 / 0.14: readiness documents and the questionnaire pre-fill ─────────


def _intake_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    # #2862: an image the name heuristic reads as a diagram (it is a screenshot).
    _w(repo, "docs/img/user-flow.png", "png")
    _w(repo, "docs/protocol-overview.md", "# Overview\nChangelog of releases.\n")
    _w(repo, "docs/spec.md", "# Specification\nThe vault must never ...\n")
    _w(repo, "src/Tok.sol", "contract Tok { function transfer(address,uint) external {} "
       "function balanceOf(address) external view returns (uint) {} }\n")
    return repo


def test_intake_no_key_unchanged(tmp_path):
    from audit_core.phases.p0_scoping.intake_readiness import run_intake

    it = run_intake(_intake_repo(tmp_path), {"inScope": ["src/Tok.sol"]},
                    output_dir=tmp_path / "out" / "p0_scoping").to_dict()
    _no_jev(it)
    q = it["questionnaire"]
    assert q["protocolTypes"] == [] and q["specAvailable"] == "" and q["nonStandardTokens"] == ""


def _intake_answers(name, q, state):
    path = state.get("path", "")
    if name == "isSpec":
        return 0.9 if path == "docs/spec.md" else 0.1
    if name == "isDiagram":
        return 0.05
    if name == "isThreatModel":
        return 0.5 if path == "docs/spec.md" else 0.05
    if name == "nonStandard":
        return 0.9
    return None


def test_intake_typed_readiness_and_prefill(tmp_path):
    from audit_core.phases.p0_scoping.intake_readiness import run_intake

    repo = _intake_repo(tmp_path)
    out = tmp_path / "out" / "p0_scoping"
    out.mkdir(parents=True)
    # A 0.7 answer on the record for the protocolTypes pre-fill.
    did = "JEV-0123456789ab"
    jev.record_decisions(out.parent, [{"id": did, "consumer": "p0#x", "consumers": ["p0#x"],
                                       "probabilities": {"vault": 0.6, "lending": 0.3,
                                                         "amm": 0.1}}])
    (out / "target-profile.json").write_text(json.dumps(
        {"protocolType": "vault", "jev": {"protocolType": {"jevDecisionId": did}}}))
    with jev.override_transport(StubTransport(_intake_answers)):
        it = run_intake(repo, {"inScope": ["src/Tok.sol"]}, output_dir=out).to_dict()
    items = {i["item"]: i for i in it["documentationReadiness"]["items"]}
    # #2862: the image is not a diagram, whatever its name says.
    assert items["architecture diagram"]["passed"] is False
    assert items["architecture diagram"]["jev"]["passed"]["heuristicValue"] is True
    assert items["spec/whitepaper"]["passed"] is True
    # The threat model was undecided: not passed, and recorded as a limitation.
    assert items["threat model"]["passed"] is False
    assert "threatModel" in it["notes"]
    q = it["questionnaire"]
    assert q["protocolTypes"] == ["vault", "lending"]
    assert q["specAvailable"] == "partial"
    assert q["nonStandardTokens"] == "src/Tok.sol"
    for key in ("protocolTypes", "specAvailable", "nonStandardTokens"):
        assert q["jev"][key]["prefilled"] is True
    assert q["jev"]["protocolTypes"]["jevDecisionId"] == did
    _ids_resolve(tmp_path / "out")
    rec = next(r for r in jev.load_decisions(tmp_path / "out") if r["id"] == did)
    assert "p0_scoping/intake.json#questionnaire.protocolTypes" in rec["consumers"]


def test_client_answers_are_never_clobbered(tmp_path):
    from audit_core.phases.p0_scoping.intake_readiness import apply_client_answers, run_intake

    repo = _intake_repo(tmp_path)
    out = tmp_path / "out" / "p0_scoping"
    with jev.override_transport(StubTransport(_intake_answers)):
        first = run_intake(repo, {"inScope": ["src/Tok.sol"]}, output_dir=out).to_dict()
    merged = apply_client_answers(first["questionnaire"],
                                  {"specAvailable": "full", "nonStandardTokens": ""})
    assert merged["specAvailable"] == "full" and "specAvailable" not in merged["jev"]
    assert merged["nonStandardTokens"] == "src/Tok.sol"  # a blank answer changes nothing
    # A client answer already in intake.json survives a keyed re-run.
    out.mkdir(parents=True, exist_ok=True)
    (out / "intake.json").write_text(json.dumps({"questionnaire": merged}))
    with jev.override_transport(StubTransport(_intake_answers)):
        again = run_intake(repo, {"inScope": ["src/Tok.sol"]}, output_dir=out).to_dict()
    assert again["questionnaire"]["specAvailable"] == "full"
    assert "specAvailable" not in again["questionnaire"]["jev"]


# ── 0.15: scope.actors trust level from the p1 answer ───────────────────────


def _p1_actors(root: Path, did: str) -> None:
    _w(root, "p1_fingerprinting/actors.json", json.dumps({"actors": [
        {"name": "Owner", "trustLevel": "trusted", "powers": ["setFee", "pause"],
         "jev": {"trustLevel": {"jevDecisionId": did, "jevConfidence": 0.9}}},
        {"name": "Keeper", "trustLevel": "semi-trusted", "powers": ["harvest"],
         "jev": {"trustLevel": {"jevDecisionId": did}}},
        {"name": "User", "trustLevel": "untrusted", "powers": []},  # no id: not a model answer
    ]}))


def test_actor_trust_seeded_from_p1(tmp_path):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    repo = tmp_path / "repo"
    _w(repo, "src/A.sol", "contract A {}\n")
    out = tmp_path / "out" / "p0_scoping"
    did = "JEV-abcdefabcdef"
    jev.record_decisions(out.parent, [{"id": did, "consumer": "p1#a", "consumers": ["p1#a"]}])
    _p1_actors(out.parent, did)
    _w(out, "scope.json", json.dumps({
        "actors": [{"name": "owner", "trustLevel": "", "powers": []},
                   {"name": "Keeper", "trustLevel": "trusted", "powers": []},  # intake-set
                   {"name": "User", "trustLevel": "", "powers": []}],
        "assumptions": ["Rates are set off-chain."]}))
    d = run_scope_recon(repo, output_dir=out, skip_tools=True).to_dict()
    actors = {a["name"]: a for a in d["actors"]}
    assert actors["owner"]["trustLevel"] == "trusted"
    assert actors["owner"]["jev"]["trustLevel"]["jevDecisionId"] == did
    assert actors["Keeper"]["trustLevel"] == "trusted" and "jev" not in actors["Keeper"]
    assert actors["User"]["trustLevel"] == ""
    assert d["assumptions"][0] == "Rates are set off-chain."
    assert d["assumptions"][1] == f"`owner` is trusted to setFee, pause ({did})"
    _ids_resolve(tmp_path / "out")
    rec = next(r for r in jev.load_decisions(tmp_path / "out") if r["id"] == did)
    assert "p0_scoping/scope.json#actors[0].trustLevel" in rec["consumers"]


def test_actor_trust_no_p1_answer_is_unchanged(tmp_path):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    repo = tmp_path / "repo"
    _w(repo, "src/A.sol", "contract A {}\n")
    out = tmp_path / "out" / "p0_scoping"
    _w(out.parent, "p1_fingerprinting/actors.json", json.dumps({"actors": [
        {"name": "Owner", "trustLevel": "trusted", "powers": []}]}))
    _w(out, "scope.json", json.dumps({"actors": [{"name": "Owner"}]}))
    d = run_scope_recon(repo, output_dir=out, skip_tools=True).to_dict()
    assert d["actors"] == [] and d["assumptions"] == []
    _no_jev(d)
