"""Phase 0 typed-decision consumers (#3712): rows 0.1 to 0.15.

No test talks to TypeSafe. The keyless path runs with a transport that fails
the test if it is ever called; the keyed path runs with a stub transport whose
answers a test sets per question, from the state it is shown. No test checks
for a finding appearing: each checks where an answer lands, that the heuristic
value stays beside it, and that the decision id resolves.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from audit_core import jev, jev_state
from audit_core.validate import _check_jev_decisions

# ── stub transport ─────────────────────────────────────────────────────────

#: ``policy(state, name, wire_question) -> raw answer value`` where the value is
#: a float (Noul probability), a ``(label, confidence)`` pair (Choice) or a
#: ``(level, confidence)`` pair (Score). ``None`` leaves the question unanswered.
Policy = Callable[[object, str, dict], object]


def _raw(policy: Policy, state, wire: dict) -> dict:
    answers = {}
    for name, q in wire.items():
        v = policy(state, name, q)
        if v is None:
            continue
        if q["type"] == "noul":
            answers[name] = {"type": "noul", "noul": float(v)}
        elif q["type"] == "choice":
            label, conf = v
            labels = list(q["criteria"])
            rest = (1 - conf) / max(1, len(labels) - 1)
            probs = {lab: (conf if lab == label else rest) for lab in labels}
            answers[name] = {"type": "choice", "choice": label,
                             "confidence": conf, "probabilities": probs}
        else:
            level, conf = v
            n = len(q["criteria"])
            rest = (1 - conf) / max(1, n - 1)
            probs = {str(i): (conf if i == level else rest) for i in range(n)}
            answers[name] = {"type": "score", "score": float(level),
                             "confidence": conf, "probabilities": probs}
    return {"model": "jev-test-1", "answers": answers}


class Stub:
    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.policy: Policy = lambda s, n, q: None

    def __call__(self, state, wire, model):
        self.calls.append((state, wire, model))
        return _raw(self.policy, state, wire)


@pytest.fixture
def stub(monkeypatch):
    s = Stub()
    monkeypatch.setenv(jev.API_KEY_ENV, "test-key")
    jev.set_transport(s)
    yield s
    jev.set_transport(None)


@pytest.fixture
def keyless(monkeypatch):
    monkeypatch.delenv(jev.API_KEY_ENV, raising=False)

    def boom(*a, **k):
        raise AssertionError("the transport must not be called without a key")

    jev.set_transport(boom)
    yield
    jev.set_transport(None)


@pytest.fixture(autouse=True)
def _memo():
    jev_state.reset_memo()
    yield
    jev_state.reset_memo()


def text_of(state) -> str:
    return state if isinstance(state, str) else json.dumps(state, sort_keys=True)


def write(root: Path, files: dict[str, str]) -> Path:
    for rel, body in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)
    return root


def assert_ids_resolve(out_root: Path) -> None:
    errors = [i for i in _check_jev_decisions(out_root) if i.severity == "error"]
    assert errors == [], errors


def all_jev_ids(obj) -> list[str]:
    return [did for _, did in jev.decision_ids_in(obj)]


# ── 0.1 / 0.2 scope recon ──────────────────────────────────────────────────

SCOPE_REPO = {
    "foundry.toml": "[profile.default]\nsrc = 'src'\n",
    "src/Vault.sol": "pragma solidity ^0.8.0;\n// UUPSUpgradeable is not used here\n"
                     "contract Vault { function deposit() external {} }\n",
    "src/Factory.sol": "pragma solidity ^0.8.0;\nimport {Clones} from './Clones.sol';\n"
                       "contract Factory { function make(address i) external returns (address) "
                       "{ return Clones.clone(i); } }\n",
    "src/test/Core.sol": "pragma solidity ^0.8.0;\ncontract Core { function run() external {} }\n",
    "src/Helper.sol": "pragma solidity ^0.8.0;\nimport 'forge-std/Test.sol';\n"
                      "contract Helper is Test { function setUp() public {} }\n",
}


def _scope_policy(state, name, q):
    t = text_of(state)
    if name == "inScope":
        if "src/test/Core.sol" in t:
            return 0.95          # audited source under test/: move in
        if "src/Helper.sol" in t:
            return 0.05          # a forge test helper under src/: move out
        return 0.9
    if q["type"] == "noul":     # upgrade families
        if name == "MinimalProxy" and "Clones.clone" in t:
            return 0.95
        return 0.02
    return None


def test_scope_recon_keyless_is_unchanged(tmp_path, keyless):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    repo = write(tmp_path / "r", SCOPE_REPO)
    out = tmp_path / "o" / "p0_scoping"
    d = run_scope_recon(repo, output_dir=out, skip_tools=True).to_dict()
    assert "jev" not in d
    assert d["inScope"] == ["src/Factory.sol", "src/Helper.sol", "src/Vault.sol"]
    assert "src/test/Core.sol" in d["outOfScope"]
    # The regex reads a comment as UUPS; that is the weakness 0.1 targets.
    assert (d["upgradeModel"], d["upgradeSurface"]) == ("UUPS, MinimalProxy", "detected")
    assert not (out.parent / jev.DECISIONS_FILE).exists()


def test_scope_recon_keyed_moves_files_and_keeps_heuristic(tmp_path, stub):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    stub.policy = _scope_policy
    repo = write(tmp_path / "r", SCOPE_REPO)
    out = tmp_path / "o" / "p0_scoping"
    d = run_scope_recon(repo, output_dir=out, skip_tools=True).to_dict()
    assert "src/test/Core.sol" in d["inScope"]
    assert "src/Helper.sol" not in d["inScope"] and "src/Helper.sol" in d["outOfScope"]
    files = d["jev"]["inScope"]["files"]
    assert files["src/test/Core.sol"]["heuristicValue"] == "out-of-scope"
    assert files["src/Helper.sol"]["heuristicValue"] == "in-scope"
    assert d["jev"]["inScope"]["movedIn"] == ["src/test/Core.sol"]
    # 0.1: the answer replaces the regex claim, the regex claim is kept.
    assert d["upgradeModel"] == "MinimalProxy"
    assert d["upgradeSurface"] == "detected"
    assert d["jev"]["upgradeSurface"]["heuristicValue"] == {
        "upgradeModel": "UUPS, MinimalProxy", "upgradeSurface": "detected"}
    assert_ids_resolve(out.parent)


def test_scope_in_scope_answer_is_readable_by_later_phases(tmp_path, stub):
    from audit_core.jev_questions import in_scope_record
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    stub.policy = _scope_policy
    repo = write(tmp_path / "r", SCOPE_REPO)
    d = run_scope_recon(repo, output_dir=tmp_path / "o" / "p0_scoping",
                        skip_tools=True).to_dict()
    rec = in_scope_record(d, "src/test/Core.sol")
    assert rec and rec["decisionId"].startswith("JEV-") and rec["state"] == "yes"


def test_low_confidence_file_answer_stays_put_and_is_noted(tmp_path, stub):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    stub.policy = lambda s, n, q: 0.5 if n == "inScope" else 0.02
    repo = write(tmp_path / "r", SCOPE_REPO)
    d = run_scope_recon(repo, output_dir=tmp_path / "o" / "p0_scoping",
                        skip_tools=True).to_dict()
    assert d["inScope"] == ["src/Factory.sol", "src/Helper.sol", "src/Vault.sol"]
    assert "could not place" in d["notes"]
    assert set(d["jev"]["inScope"]["unresolved"]) >= {"src/test/Core.sol"}


def test_upgrade_claim_unknown_when_unsure(tmp_path, stub):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    stub.policy = lambda s, n, q: 0.9 if n == "inScope" else 0.5
    repo = write(tmp_path / "r", SCOPE_REPO)
    d = run_scope_recon(repo, output_dir=tmp_path / "o" / "p0_scoping",
                        skip_tools=True).to_dict()
    assert (d["upgradeModel"], d["upgradeSurface"]) == ("", "unknown")
    assert d["jev"]["upgradeSurface"]["heuristicValue"]["upgradeModel"] == "UUPS, MinimalProxy"


def test_upgrade_claim_none_found_only_when_every_family_is_no():
    from audit_core.phases.p0_scoping.scope_recon import (
        resolve_upgrade_states,
        upgrade_claim_from_states,
    )

    fams = ["UUPS", "Diamond"]
    no = {"a.sol": {"UUPS": "no", "Diamond": "no"}}
    assert upgrade_claim_from_states(resolve_upgrade_states(no, fams),
                                     initializer=False, complete=True) == ("", "none-found")
    # A file that was not answered means the claim cannot be none-found.
    assert upgrade_claim_from_states(resolve_upgrade_states(no, fams),
                                     initializer=False, complete=False) == ("", "unknown")


def test_upgrade_claim_is_order_independent_for_diamond_plus_uups():
    """#3001: a Diamond facet and a UUPS satellite, in either walk order."""
    from audit_core.phases.p0_scoping.scope_recon import (
        resolve_upgrade_states,
        upgrade_claim_from_states,
    )

    fams = ["UUPS", "Diamond"]
    a = {"facet.sol": {"UUPS": "no", "Diamond": "yes"},
         "sat.sol": {"UUPS": "yes", "Diamond": "no"}}
    b = dict(reversed(list(a.items())))
    ra = upgrade_claim_from_states(resolve_upgrade_states(a, fams),
                                   initializer=True, complete=True)
    rb = upgrade_claim_from_states(resolve_upgrade_states(b, fams),
                                   initializer=True, complete=True)
    assert ra == rb == ("UUPS, Diamond, InitializerBased", "detected")


def test_scope_recon_keyed_is_byte_identical_across_runs(tmp_path, stub):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    stub.policy = _scope_policy
    repo = write(tmp_path / "r", SCOPE_REPO)
    out = tmp_path / "o" / "p0_scoping"
    one = json.dumps(run_scope_recon(repo, output_dir=out, skip_tools=True).to_dict())
    two = json.dumps(run_scope_recon(repo, output_dir=out, skip_tools=True).to_dict())
    assert one == two


# ── 0.3 / 0.4 prior audits, 0.6 known issues ───────────────────────────────

AUDIT_REPO = {
    "audits/2024-01-spearbit.md": "# Spearbit Security Review\n\nFindings: H-01 ...\n",
    "audits/Report.md": "# Security review of Vault\n\nPrepared by Zellic.\n",
    "audits/threat-model.md": "# Threat model\n\nActors and trust assumptions.\n",
    "security/notes.md": "# Audit by Cyfrin\n\nSummary of findings.\n",
    "README.md": (
        "# Proj\n\n## Audits\n\nThe report is [here](https://x.io/pashov-report.pdf).\n"
        "See also [our blog](https://x.io/blog).\n\n"
        "## Known Issues\n\n"
        "- Admin can pause withdrawals at any time\n"
        "- Rounding favours the vault\n"
        "- [Docs](https://x.io)\n"
    ),
}


def _audit_policy(state, name, q):
    t = text_of(state)
    if name == "isAuditReport":
        if "threat-model" in t or "x.io/blog" in t:
            return 0.05
        return 0.95
    if name == "firm":
        if "Zellic" in t:
            return ("Zellic", 0.9)
        if "Cyfrin" in t:
            return ("Cyfrin", 0.9)
        return ("unknown", 0.9)
    if name == "knownIssue":
        return 0.02 if state["bullet"].startswith("[Docs]") else 0.9
    return None


def test_prior_audits_keyless_unchanged(tmp_path, keyless):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    repo = write(tmp_path / "r", AUDIT_REPO)
    d = run_scope_recon(repo, output_dir=tmp_path / "o" / "p0_scoping",
                        skip_tools=True).to_dict()
    paths = [a["reportPath"] or a["url"] for a in d["previousAudits"]]
    # The filename regex: a threat model under audits/ counts (strict dir),
    # an audit under security/ whose name does not say so does not.
    assert "audits/threat-model.md" in paths
    assert "security/notes.md" not in paths
    assert "https://x.io/pashov-report.pdf" in paths
    assert not any("jev" in a for a in d["previousAudits"])
    titles = [k["title"] for k in d["knownIssues"]]
    assert "Rounding favours the vault" in titles
    assert all("jev" not in k for k in d["knownIssues"])


def test_prior_audits_keyed_screens_documents_and_fills_blank_firm(tmp_path, stub):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    stub.policy = _audit_policy
    repo = write(tmp_path / "r", AUDIT_REPO)
    out = tmp_path / "o" / "p0_scoping"
    d = run_scope_recon(repo, output_dir=out, skip_tools=True).to_dict()
    by = {a["reportPath"] or a["url"]: a for a in d["previousAudits"]}
    # #2702: the design doc is no longer a prior audit; the note says why.
    assert "audits/threat-model.md" not in by
    assert "not listed as prior audits" in d["notes"]
    # A confident yes admits a file the filename filter rejected.
    assert by["security/notes.md"]["jev"]["isAuditReport"]["heuristicValue"] == "not-a-report"
    # The firm fills a blank auditor, and never replaces a filename match.
    assert by["audits/Report.md"]["auditor"] == "Zellic"
    assert by["audits/2024-01-spearbit.md"]["auditor"] == "Spearbit"
    assert by["audits/2024-01-spearbit.md"]["jev"]["firm"]["heuristicValue"] == "Spearbit"
    # 0.4: the linked report stays, with its regex verdict beside it.
    assert by["https://x.io/pashov-report.pdf"]["jev"]["isAuditReport"]["heuristicValue"] \
        == "audit-report"
    assert "https://x.io/blog" not in by
    assert_ids_resolve(out.parent)


def test_unknown_firm_is_never_written(tmp_path, stub):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    stub.policy = lambda s, n, q: 0.95 if n == "isAuditReport" else (
        ("Zellic", 0.5) if n == "firm" else None)
    repo = write(tmp_path / "r", {"audits/Report.md": "# Review\n"})
    d = run_scope_recon(repo, output_dir=tmp_path / "o" / "p0_scoping",
                        skip_tools=True).to_dict()
    entry = d["previousAudits"][0]
    assert entry["auditor"] == "" and entry["jev"]["firm"]["answer"] == "Zellic"


def test_erc4626_file_is_not_attributed_to_c4(tmp_path, stub):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    stub.policy = lambda s, n, q: 0.95 if n == "isAuditReport" else ("unknown", 0.9)
    repo = write(tmp_path / "r", {"audits/erc4626-vault-review.md": "# Vault review\n"})
    d = run_scope_recon(repo, output_dir=tmp_path / "o" / "p0_scoping",
                        skip_tools=True).to_dict()
    assert d["previousAudits"][0]["auditor"] == ""


def test_linked_audit_unsure_rejected_link_is_noted_not_added(tmp_path, stub):
    from audit_core.phases.p0_scoping.prior_audits import (
        detect_linked_audits,
        jev_screen_linked_audits,
    )

    stub.policy = lambda s, n, q: 0.5
    repo = write(tmp_path / "r", {"README.md": AUDIT_REPO["README.md"]})
    base = detect_linked_audits(repo)
    out, limits = jev_screen_linked_audits(repo, base, tmp_path / "o")
    assert [e.url for e in out] == [e.url for e in base]
    assert any("x.io/blog" in m for m in limits)


def test_known_issues_keyed_uses_the_noul_and_keeps_severity_blank(tmp_path, stub):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    stub.policy = _audit_policy
    repo = write(tmp_path / "r", AUDIT_REPO)
    out = tmp_path / "o" / "p0_scoping"
    d = run_scope_recon(repo, output_dir=out, skip_tools=True).to_dict()
    ki = {k["title"]: k for k in d["knownIssues"]}
    assert set(ki) == {"Admin can pause withdrawals at any time", "Rounding favours the vault"}
    # #3008: no prose item gains a severity or a graded id.
    assert all(k["severity"] == "" and k["id"].startswith("known-issues-")
               for k in ki.values())
    assert ki["Rounding favours the vault"]["jev"]["knownIssue"]["heuristicValue"] == "declared"
    assert_ids_resolve(out.parent)


def test_known_issue_short_bullet_admitted_only_on_confident_yes(tmp_path, stub):
    from audit_core.phases.p0_scoping.scope_recon import _jev_known_issues_from_sections

    text = "## Known Issues\n\n- No slippage\n- A long enough declaration here\n"
    stub.policy = lambda s, n, q: 0.95
    got = _jev_known_issues_from_sections(text, "README.md", tmp_path / "o")
    assert [e.title for e in got] == ["No slippage", "A long enough declaration here"]
    assert got[0].jev["knownIssue"]["heuristicValue"] == "not-declared"
    stub.policy = lambda s, n, q: 0.5
    jev.set_transport(stub)  # forget the in-process answer cache
    got = _jev_known_issues_from_sections(text, "README2.md", tmp_path / "o2")
    assert [e.title for e in got] == ["A long enough declaration here"]


# ── 0.5 prior-report row severity and status ───────────────────────────────

LAYOUT_A = """\
Id        Title                                   Risk      Fixed
TEM-1     Reentrancy in withdraw                  High      Fixed
TEM-2     Missing event                           Low       Acknowledged
"""

LAYOUT_B = """\
Summary of findings (severity and status are in the detail section)
VLT-1   Oracle price can be stale
VLT-2   Fee rounding favours the user
"""

LAYOUT_C = """\
Finding QS-7 below was rated Medium and the team mitigated it in PR 12.
QS-7    Unbounded loop in claim
"""

_LABELS = {"VLT-1": ("high", "fixed"), "VLT-2": ("medium", "acknowledged"),
           "QS-7": ("medium", "mitigated"), "TEM-1": ("high", "fixed"),
           "TEM-2": ("low", "acknowledged")}


def _row_policy(state, name, q):
    sev, status = _LABELS[state["id"]]
    return (sev, 0.9) if name == "severity" else (status, 0.9)


@pytest.mark.parametrize("layout", [LAYOUT_A, LAYOUT_B, LAYOUT_C])
def test_report_rows_match_labels_on_three_layouts(tmp_path, stub, layout):
    from audit_core.phases.p0_scoping.prior_audits import (
        jev_fill_report_rows,
        parse_report_findings,
    )

    stub.policy = _row_policy
    rows = parse_report_findings(layout, "https://x/r.pdf")
    assert rows
    filled = jev_fill_report_rows(layout, rows, tmp_path / "o")
    for r in filled:
        assert (r.severity, r.status) == _LABELS[r.id]
        assert r.jev["severity"]["decisionId"].startswith("JEV-")


def test_report_rows_current_layout_values_are_never_overwritten(tmp_path, stub):
    from audit_core.phases.p0_scoping.prior_audits import (
        jev_fill_report_rows,
        parse_report_findings,
    )

    before = [(r.severity, r.status) for r in parse_report_findings(LAYOUT_A, "u")]
    stub.policy = lambda s, n, q: ("critical", 0.99) if n == "severity" else ("fixed", 0.99)
    after = jev_fill_report_rows(LAYOUT_A, parse_report_findings(LAYOUT_A, "u"), tmp_path / "o")
    assert [(r.severity, r.status) for r in after] == before
    assert after[0].jev["severity"]["heuristicValue"] == "high"


def test_report_rows_low_confidence_stays_blank(tmp_path, stub):
    from audit_core.phases.p0_scoping.prior_audits import (
        jev_fill_report_rows,
        parse_report_findings,
    )

    stub.policy = lambda s, n, q: ("high", 0.4)
    rows = jev_fill_report_rows(LAYOUT_B, parse_report_findings(LAYOUT_B, "u"), tmp_path / "o")
    assert all(r.severity == "" and r.status == "" for r in rows)


def test_report_rows_keyless_never_asks(tmp_path, keyless, monkeypatch):
    import audit_core.phases.p0_scoping.prior_audits as pa
    from audit_core.models import PreviousAuditEntry

    text = LAYOUT_A
    monkeypatch.setattr(pa.shutil, "which", lambda b: "/usr/bin/curl")

    class _P:
        returncode = 0

    def fake_run(argv, **kw):
        Path(argv[argv.index("-o") + 1]).write_text(text)
        return _P()

    monkeypatch.setattr(pa.subprocess, "run", fake_run)
    issues, _ = pa.fetch_linked_issues([PreviousAuditEntry(url="https://x/r.md")],
                                       fetch=True, output_dir=tmp_path)
    assert [(i.severity, i.status) for i in issues] == [("high", "fixed"), ("low", "acknowledged")]
    assert all(not i.jev for i in issues)


# ── 0.7 protocol type, 0.8 zk / math flag ──────────────────────────────────

PROFILE_REPO = {
    "README.md": "# Pie\n\nA weighted basket of tokens you mint and redeem.\n\n## Build\n",
    "src/Pie.sol": "pragma solidity ^0.8.0;\n"
                   "contract Pie { function totalAssets() public view returns (uint) {}\n"
                   "  // repairing the accounting bug; see SignatureVerifier notes\n"
                   "  function mint(uint w) external {} }\n",
    "src/Weights.sol": "pragma solidity ^0.8.0;\n"
                       "contract Weights { function convertToShares(uint a) public {} }\n",
}


def _profile_policy(state, name, q):
    if name == "protocolType":
        return ("asset-management", 0.85)
    if name == "zkOrMathHeavy":
        return 0.05
    return None


def _profile(repo, out, scope=None):
    from audit_core.phases.p0_scoping.target_profile import run_target_profile

    return run_target_profile(repo, scope or {}, output_dir=out).to_dict()


def test_target_profile_keyless_unchanged(tmp_path, keyless):
    repo = write(tmp_path / "r", PROFILE_REPO)
    d = _profile(repo, tmp_path / "o" / "p0_scoping")
    assert "jev" not in d
    assert d["protocolType"] == "vault"            # the keyword count
    assert d["selection"]["zkOrMathHeavy"] is True  # "Verifier" in a comment


def test_target_profile_keyed_choice_and_noul(tmp_path, stub):
    stub.policy = _profile_policy
    repo = write(tmp_path / "r", PROFILE_REPO)
    out = tmp_path / "o" / "p0_scoping"
    d = _profile(repo, out)
    # #3410: the basket is no longer read as a vault; the count is kept.
    assert d["protocolType"] == "asset-management"
    assert d["jev"]["protocolType"]["heuristicValue"] == "vault"
    assert d["priorityObjectives"]  # derived from the answered type
    # 0.8: prose and a signature-verifier comment do not set the flag.
    assert d["selection"]["zkOrMathHeavy"] is False
    assert d["jev"]["zkOrMathHeavy"]["heuristicValue"] is True
    assert set(d["jev"]["zkOrMathHeavy"]["files"]) == {"src/Pie.sol", "src/Weights.sol"}
    assert_ids_resolve(out.parent)
    rec = json.loads((out.parent / jev.DECISIONS_FILE).read_text())
    pt = [r for r in rec["decisions"] if r["name"] == "protocolType"][0]
    # The per-label distribution is on the record for p1 row 1.2.
    assert "asset-management" in pt["probabilities"] and "vault" in pt["probabilities"]


def test_protocol_type_does_not_depend_on_inscope_order(tmp_path, stub):
    """#3089: no list-order tie-break once the Choice answers."""
    stub.policy = _profile_policy
    repo = write(tmp_path / "r", PROFILE_REPO)
    a = _profile(repo, tmp_path / "o1" / "p0_scoping",
                 {"inScope": ["src/Pie.sol", "src/Weights.sol"]})
    b = _profile(repo, tmp_path / "o2" / "p0_scoping",
                 {"inScope": ["src/Weights.sol", "src/Pie.sol"]})
    assert a["protocolType"] == b["protocolType"] == "asset-management"


def test_protocol_type_low_confidence_keeps_regex_and_says_so(tmp_path, stub):
    stub.policy = lambda s, n, q: ("asset-management", 0.4) if n == "protocolType" else 0.5
    repo = write(tmp_path / "r", PROFILE_REPO)
    d = _profile(repo, tmp_path / "o" / "p0_scoping")
    assert d["protocolType"] == "vault"
    assert d["selection"]["zkOrMathHeavy"] is True
    assert "could not settle the protocol type" in d["coverageLimitation"]
    assert "zk / math-heavy" in d["coverageLimitation"]


def test_explicit_protocol_type_is_never_asked(tmp_path, stub):
    from audit_core.phases.p0_scoping.target_profile import run_target_profile

    stub.policy = _profile_policy
    repo = write(tmp_path / "r", PROFILE_REPO)
    d = run_target_profile(repo, {}, protocol_type="lending",
                           output_dir=tmp_path / "o" / "p0_scoping").to_dict()
    assert d["protocolType"] == "lending" and "protocolType" not in d.get("jev", {})


def test_zk_math_flag_matches_regex_where_regex_is_right(tmp_path, stub):
    stub.policy = lambda s, n, q: 0.95 if "mulDiv" in text_of(s) else 0.05
    repo = write(tmp_path / "r", {
        "src/Math.sol": "contract M { function f(uint a) public { FullMath.mulDiv(a, 1, 2); } }\n",
        "src/Plain.sol": "contract P { function g() public {} }\n"})
    d = _profile(repo, tmp_path / "o" / "p0_scoping")
    assert d["selection"]["zkOrMathHeavy"] is True
    assert d["jev"]["zkOrMathHeavy"]["heuristicValue"] is True


# ── 0.9 segment complexity tier ────────────────────────────────────────────

EFFORT_REPO = {
    "src/core/Pool.sol": "pragma solidity ^0.8.0;\n"
                         "contract Pool {\n  mapping(address => address) public pairing;\n"
                         "  function match_(uint a) external {}\n}\n",
    "src/periphery/Router.sol": "pragma solidity ^0.8.0;\n"
                                "contract Router { function go() external {} }\n",
}


def _effort(repo, out, profile=None):
    from audit_core.phases.p0_scoping.effort_estimation import run_effort_estimate

    return run_effort_estimate(repo, {}, None, target_profile=profile,
                               output_dir=out).to_dict()


def test_effort_keyless_unchanged(tmp_path, keyless):
    repo = write(tmp_path / "r", EFFORT_REPO)
    d = _effort(repo, tmp_path / "o" / "p0_scoping")
    segs = {s["name"]: s for s in d["segments"]}
    assert all("jev" not in s for s in d["segments"])
    assert segs["periphery"]["multiplier"] == 1.0


def test_effort_keyed_score_regrades_a_prose_match(tmp_path, keyless):
    """#2819: an English "pairing" comment tripled a segment's review-days."""
    repo = write(tmp_path / "r", EFFORT_REPO)
    base = {s["name"]: s for s in _effort(repo, tmp_path / "k" / "p0_scoping")["segments"]}
    import os

    os.environ[jev.API_KEY_ENV] = "test-key"
    stub = Stub()
    stub.policy = lambda s, n, q: (1, 0.9)  # "standard"
    jev.set_transport(stub)
    try:
        out = tmp_path / "o" / "p0_scoping"
        d = _effort(repo, out)
    finally:
        os.environ.pop(jev.API_KEY_ENV, None)
        jev.set_transport(None)
    segs = {s["name"]: s for s in d["segments"]}
    # A `pairing` mapping reads as pairing crypto: today ×3.0, now the
    # standard multiplier, with the keyword grade kept beside it.
    assert base["core"]["multiplier"] == 3.0
    assert segs["core"]["multiplier"] == 1.0
    assert segs["core"]["jev"]["complexity"]["heuristicValue"]["multiplier"] == 3.0
    # A segment with no arithmetic or crypto code is unchanged.
    for k in ("multiplier", "complexityTier", "auditorDays", "factors"):
        assert segs["periphery"][k] == base["periphery"][k]
    assert all(s["jev"]["complexity"]["decisionId"] for s in d["segments"])
    assert_ids_resolve(out.parent)


def test_effort_low_confidence_keeps_keyword_tier(tmp_path, stub):
    stub.policy = lambda s, n, q: (3, 0.3)
    repo = write(tmp_path / "r", EFFORT_REPO)
    d = _effort(repo, tmp_path / "o" / "p0_scoping")
    assert all(s["jev"]["complexity"]["tier"] == "unknown" for s in d["segments"])
    assert "could not grade" in d["notes"]
    assert {s["name"]: s["multiplier"] for s in d["segments"]}["periphery"] == 1.0


def test_apply_segment_tier_keeps_global_factors():
    from audit_core.models import EffortSegment
    from audit_core.phases.p0_scoping.effort_estimation import apply_segment_tier

    seg = EffortSegment(name="x", nsloc=500, complexityTier="standard", multiplier=0.8,
                        auditorDays=0.8, factors=["well-documented-prior-audits"])
    apply_segment_tier(seg, "complex", [(0.8, "well-documented-prior-audits")])
    assert seg.multiplier == 1.6 and seg.auditorDays == 1.6
    assert seg.factors == ["typed-model:complex", "well-documented-prior-audits"]


# ── 0.10 vendored-dep diff relevance ───────────────────────────────────────

LIB_SRC = ("pragma solidity ^0.8.0;\n// Guarded vault\ncontract Lib {\n"
           "  function pull() external nonReentrant {}\n}\n")


def _git(cwd: Path, *args: str) -> None:
    import subprocess

    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True,
                   env={"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
                        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t",
                        "HOME": str(cwd), "PATH": "/usr/bin:/bin:/usr/local/bin"})


def _vendored_repo(root: Path, edited: str) -> Path:
    repo = write(root, {"src/Vault.sol": "import 'oz/Lib.sol';\ncontract Vault {}\n",
                        "lib/oz/Lib.sol": LIB_SRC})
    _git(repo, "init", "-q")
    lib = repo / "lib" / "oz"
    _git(lib, "init", "-q")
    _git(lib, "add", "-A")
    _git(lib, "commit", "-q", "-m", "v")
    (lib / "Lib.sol").write_text(edited)
    return repo


def _relevance_policy(state, name, q):
    removed = [ln for ln in state["diff"].splitlines()
               if ln.startswith("-") and "nonReentrant" in ln]
    return 0.92 if removed else 0.08


@pytest.mark.parametrize("edited,expected", [
    (LIB_SRC.replace("// Guarded vault", "// Guarded vault, reviewed"), "no"),
    (LIB_SRC.replace(" nonReentrant", ""), "yes"),
])
def test_vendored_relevance_is_advisory_beside_the_measured_row(tmp_path, stub, edited, expected):
    from audit_core.phases.p0_scoping.provenance_check import (
        check_vendored_deps,
        jev_vendored_relevance,
    )

    stub.policy = _relevance_policy
    repo = _vendored_repo(tmp_path / "r", edited)
    deps = check_vendored_deps(repo)
    measured = [(d.path, d.locallyModified, d.diffSummary) for d in deps]
    out = tmp_path / "o" / "p0_scoping"
    jev_vendored_relevance([d for d in deps if d.locallyModified], repo,
                           {"inScope": ["src/Vault.sol"]}, out)
    # The measured git-status result is byte-identical; only the advisory differs.
    assert [(d.path, d.locallyModified, d.diffSummary) for d in deps] == measured
    rec = deps[0].jev["securityRelevant"]
    assert rec["state"] == expected
    sent = stub.calls[-1][0]
    assert sent["importedBy"] == ["src/Vault.sol"]
    assert_ids_resolve(out.parent)


def test_vendored_relevance_keyless_never_asks(tmp_path, keyless):
    from audit_core.phases.p0_scoping.provenance_check import run_provenance_check

    repo = _vendored_repo(tmp_path / "r", LIB_SRC.replace(" nonReentrant", ""))
    prov = run_provenance_check(repo, {}, output_dir=tmp_path / "o" / "p0_scoping",
                                skip_tools=True).to_dict()
    assert all("jev" not in d for d in prov["vendoredDeps"])


# ── 0.11 address kind pre-classification ───────────────────────────────────

_ADDR_P = "0x" + "1" * 40
_ADDR_F = "0x" + "2" * 40
_ADDR_N = "0x" + "3" * 40

DEPLOY_REPO = {
    "src/VaultProxy.sol": "contract VaultProxy { fallback() external { } }\n",
    "src/PoolFactory.sol": "contract PoolFactory { function create() external {} }\n",
    "script/Deploy.s.sol": (
        "contract Deploy {\n  function run() external {\n"
        "    VaultProxy p = new VaultProxy();\n"
        "    PoolFactory f = new PoolFactory();\n  }\n}\n"),
    "broadcast/Deploy.s.sol/1/run-latest.json": json.dumps({"chain": 1, "transactions": [
        {"contractAddress": _ADDR_P, "contractName": "VaultProxy"},
        {"contractAddress": _ADDR_F, "contractName": "PoolFactory"},
        {"contractAddress": _ADDR_N, "contractName": "Mystery"},
    ]}),
}


def _kind_policy(state, name, q):
    if state["label"] == "VaultProxy":
        return ("proxy", 0.9)
    if state["label"] == "PoolFactory":
        return ("factory", 0.5)  # unsure
    return ("singleton", 0.9)


def _dset(repo, out):
    from audit_core.phases.p0_scoping.deployment_enumeration import run_deployment_set

    return run_deployment_set(repo, {"inScope": ["src/VaultProxy.sol", "src/PoolFactory.sol"]},
                              None, output_dir=out).to_dict()


def _instances(d):
    return {i["address"]: i for ch in d["chains"] for i in ch["instances"]}


def test_deployment_keyless_unchanged(tmp_path, keyless):
    repo = write(tmp_path / "r", DEPLOY_REPO)
    d = _dset(repo, tmp_path / "o" / "p0_scoping")
    inst = _instances(d)
    assert {i["kind"] for i in inst.values()} == {"unknown"}
    assert all("jev" not in i for i in inst.values())
    assert sum("classify (proxy/factory/singleton) via RPC" in u for u in d["unresolved"]) == 3


def test_deployment_keyed_preclassifies_and_keeps_the_rpc_lead(tmp_path, stub):
    stub.policy = _kind_policy
    repo = write(tmp_path / "r", DEPLOY_REPO)
    out = tmp_path / "o" / "p0_scoping"
    d = _dset(repo, out)
    inst = _instances(d)
    assert inst[_ADDR_P]["kind"] == "proxy"
    assert inst[_ADDR_P]["jev"]["kind"]["decisionId"].startswith("JEV-")
    assert inst[_ADDR_P]["jev"]["kind"]["preClassification"] is True
    # Unsure stays unknown; no deploy call or contract to read is never asked.
    assert inst[_ADDR_F]["kind"] == "unknown" and "jev" in inst[_ADDR_F]
    assert inst[_ADDR_N]["kind"] == "unknown" and "jev" not in inst[_ADDR_N]
    leads = " | ".join(d["unresolved"])
    assert f"{_ADDR_P} (VaultProxy): pre-classified as proxy" in leads
    assert "confirm via RPC" in leads
    assert f"{_ADDR_F} (PoolFactory): classify" in leads
    assert_ids_resolve(out.parent)


# ── 0.12 dependency reconciliation ─────────────────────────────────────────

DEP_REPO = {
    "src/Vault.sol": ('import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";\n'
                      'import {Fork} from "lib/forked/Fork.sol";\ncontract Vault {}\n'),
    "lib/forked/Fork.sol": "contract Fork {}\n",
}
DEP_SCOPE = {
    "inScope": ["src/Vault.sol"],
    "outOfScope": ["lib/"],
    "dependencies": [
        {"name": "openzeppelin", "type": "npm", "path": "node_modules/@openzeppelin"},
        {"name": "forked", "type": "git-submodule"},
        {"name": "solady", "type": "git-submodule"},
    ],
}


def _deps(repo, out):
    from audit_core.phases.p0_scoping.semi_automated_scoping import (
        run_semi_automated_scoping,
    )

    return {d["name"]: d for d in
            run_semi_automated_scoping(repo, DEP_SCOPE, output_dir=out).to_dict()[
                "dependencyReconciliation"]}


def test_dependency_reconciliation_keyless_unchanged(tmp_path, keyless):
    repo = write(tmp_path / "r", DEP_REPO)
    deps = _deps(repo, tmp_path / "o" / "p0_scoping")
    assert all("jev" not in d for d in deps.values())


def test_dependency_reconciliation_keyed_settles_only_review_rows(tmp_path, keyless):
    repo = write(tmp_path / "r", DEP_REPO)
    base = _deps(repo, tmp_path / "k" / "p0_scoping")
    import os

    os.environ[jev.API_KEY_ENV] = "test-key"
    stub = Stub()
    stub.policy = lambda s, n, q: ("exclude", 0.9) if n == "recommendation" else (
        "well-known-library", 0.9)
    jev.set_transport(stub)
    try:
        out = tmp_path / "o" / "p0_scoping"
        deps = _deps(repo, out)
    finally:
        os.environ.pop(jev.API_KEY_ENV, None)
        jev.set_transport(None)
    for name, b in base.items():
        d = deps[name]
        assert d["jev"]["recommendation"]["heuristicValue"] == b["recommendation"]
        assert d["jev"]["reason"]["answer"] == "well-known-library"
        if b["recommendation"] == "review":
            assert d["recommendation"] == "exclude"
        else:
            # A dependency the substring test resolves resolves the same way.
            assert (d["recommendation"], d["reason"]) == (b["recommendation"], b["reason"])
    assert any(b["recommendation"] == "review" for b in base.values())
    assert_ids_resolve(out.parent)


def test_dependency_reconciliation_unsure_keeps_review(tmp_path, stub):
    stub.policy = lambda s, n, q: ("include", 0.4) if n == "recommendation" else ("unknown", 0.9)
    repo = write(tmp_path / "r", DEP_REPO)
    deps = _deps(repo, tmp_path / "o" / "p0_scoping")
    assert any(d["recommendation"] == "review" for d in deps.values())


# ── 0.13 readiness documents, 0.14 questionnaire pre-fill ──────────────────

INTAKE_REPO = {
    "README.md": "# Proj\n\n![logo](assets/logo.png)\n\n![arch](docs/flow.svg)\n",
    "assets/logo.png": "\x89PNG\r\n\x1a\n" + "\0" * 16,
    "docs/flow.svg": "<svg></svg>",
    "docs/design.md": "# Design\n\nThe vault holds deposits and mints shares 1:1.\n",
    "SECURITY.md": "Report bugs to sec@example.com. We have a threat model internally.\n",
    "src/Token.sol": "contract Token { function transfer(address to, uint a) public {} }\n",
    "src/Vault.sol": "contract Vault { function deposit() public {} }\n",
}
INTAKE_SCOPE = {"inScope": ["src/Token.sol", "src/Vault.sol"]}


def _intake_policy(state, name, q):
    path = state.get("path", "")
    if name == "spec":
        return 0.9 if path == "docs/design.md" else 0.05
    if name == "diagram":
        return 0.9 if path == "docs/flow.svg" else 0.05
    if name == "threatModel":
        return 0.05
    if name == "nonStandardToken":
        return 0.9 if "Token" in state.get("file", "") else 0.05
    return None


def _items(d):
    return {i["item"]: i for i in d["documentationReadiness"]["items"]}


def test_intake_keyless_unchanged(tmp_path, keyless):
    from audit_core.phases.p0_scoping.intake_readiness import run_intake

    repo = write(tmp_path / "r", INTAKE_REPO)
    d = run_intake(repo, INTAKE_SCOPE, None, output_dir=tmp_path / "o" / "p0_scoping").to_dict()
    assert "jev" not in d["questionnaire"]
    assert all("jev" not in i for i in d["documentationReadiness"]["items"])
    assert d["questionnaire"]["specAvailable"] == "" and d["questionnaire"]["protocolTypes"] == []


def test_intake_keyed_reads_documents(tmp_path, stub):
    from audit_core.phases.p0_scoping.intake_readiness import run_intake

    stub.policy = _intake_policy
    repo = write(tmp_path / "r", INTAKE_REPO)
    out = tmp_path / "o" / "p0_scoping"
    d = run_intake(repo, INTAKE_SCOPE, None, output_dir=out).to_dict()
    items = _items(d)
    assert items["spec/whitepaper"]["passed"] is True
    assert items["architecture diagram"]["passed"] is True
    assert "assets/logo.png" in items["architecture diagram"]["jev"]["documents"]
    assert items["architecture diagram"]["jev"]["documents"]["assets/logo.png"]["state"] == "no"
    # A SECURITY.md that only mentions a threat model no longer passes (#2632).
    assert items["threat model"]["passed"] is False
    assert items["threat model"]["jev"]["heuristicValue"] is True
    assert_ids_resolve(out.parent)


def test_intake_logo_alone_is_not_a_diagram(tmp_path, stub):
    """#2862, and the class-36 row 36.2 fires on the fixture that lacks one."""
    from audit_core.phases.p0_scoping.intake_readiness import run_intake
    from audit_core.phases.p3_automated_triage.process_defect_scan import readiness_findings

    stub.policy = lambda s, n, q: 0.05
    repo = write(tmp_path / "r", {"docs/logo-flow.png": "\x89PNG\r\n\x1a\n" + "\0" * 16,
                                  "README.md": "# P\n"})
    d = run_intake(repo, {}, None, output_dir=tmp_path / "o" / "p0_scoping").to_dict()
    assert _items(d)["architecture diagram"]["passed"] is False
    fired = " ".join(str(f) for f in readiness_findings(d["documentationReadiness"]))
    assert "36.2" in fired and "36.3" in fired


def test_intake_unsure_documents_stay_unpassed_and_say_so(tmp_path, stub):
    from audit_core.phases.p0_scoping.intake_readiness import run_intake

    stub.policy = lambda s, n, q: 0.5
    repo = write(tmp_path / "r", INTAKE_REPO)
    d = run_intake(repo, INTAKE_SCOPE, None, output_dir=tmp_path / "o" / "p0_scoping").to_dict()
    spec = _items(d)["spec/whitepaper"]
    assert spec["passed"] is False and "unsure" in spec["detail"]


def test_questionnaire_prefill_marks_and_client_answers_win(tmp_path, stub):
    from audit_core.phases.p0_scoping.intake_readiness import (
        apply_client_answers,
        run_intake,
    )
    from audit_core.phases.p0_scoping.target_profile import run_target_profile

    repo = write(tmp_path / "r", INTAKE_REPO)
    out = tmp_path / "o" / "p0_scoping"
    stub.policy = lambda s, n, q: ("vault", 0.9) if n == "protocolType" else (
        _intake_policy(s, n, q) if n != "zkOrMathHeavy" else 0.05)
    prof = run_target_profile(repo, INTAKE_SCOPE, output_dir=out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "target-profile.json").write_text(json.dumps(prof.to_dict()))
    stub.policy = _intake_policy
    d = run_intake(repo, INTAKE_SCOPE, None, output_dir=out).to_dict()
    q = d["questionnaire"]
    assert q["protocolTypes"] == ["vault"]
    assert q["specAvailable"] == "partial"
    assert q["nonStandardTokens"] == "src/Token.sol"
    for field_name in ("protocolTypes", "specAvailable", "nonStandardTokens"):
        assert q["jev"][field_name]["prefilled"] is True
    assert all_jev_ids(q)
    (out / "intake.json").write_text(json.dumps(d))
    assert_ids_resolve(out.parent)
    applied = apply_client_answers(q, {"specAvailable": "full", "protocolTypes": [],
                                       "nonStandardTokens": "fee-on-transfer USDT"})
    assert applied["specAvailable"] == "full"
    assert applied["nonStandardTokens"] == "fee-on-transfer USDT"
    assert applied["protocolTypes"] == ["vault"]          # a blank never erases
    assert set(applied["jev"]) == {"protocolTypes"}


def test_questionnaire_unsure_token_answer_leaves_blank(tmp_path, stub):
    from audit_core.phases.p0_scoping.intake_readiness import run_intake

    stub.policy = lambda s, n, q: 0.5 if n == "nonStandardToken" else _intake_policy(s, n, q)
    repo = write(tmp_path / "r", INTAKE_REPO)
    d = run_intake(repo, INTAKE_SCOPE, None, output_dir=tmp_path / "o" / "p0_scoping").to_dict()
    assert d["questionnaire"]["nonStandardTokens"] == ""
    assert "nonStandardTokens" not in d["questionnaire"].get("jev", {})


def test_intake_render_marks_prefill_and_hides_provenance():
    from audit_core.render import render

    md = render("intake.json", {"questionnaire": {
        "specAvailable": "partial",
        "jev": {"specAvailable": {"prefilled": True, "documents": {}}}}})
    assert "pre-filled by the typed model" in md
    assert "**jev:**" not in md


# ── 0.15 actor trust from the p1 answer ────────────────────────────────────


def _p1_actor_answers(root: Path, levels: dict[str, tuple[str, float]], stub) -> None:
    """Simulate p1 row 1.7: ask the shared trust question, write actors.json."""
    from audit_core.jev_questions import ACTOR_TRUST

    stub.policy = lambda s, n, q: levels[s["actor"]]
    actors = []
    for name, _ in levels.items():
        r = jev.ask({"actor": name}, {"trustLevel": ACTOR_TRUST},
                    output_dir=root / "p1_fingerprinting", phase="p1",
                    consumer=f"p1_fingerprinting/actors.json#actors[{name}].jev")
        a = r.get("trustLevel")
        actors.append({"name": name, "powers": [f"{name.lower()}Power"],
                       "trustLevel": jev.choice_label(a, unknown=""),
                       "jev": {"trustLevel": a.record()}})
    (root / "p1_fingerprinting").mkdir(parents=True, exist_ok=True)
    (root / "p1_fingerprinting" / "actors.json").write_text(json.dumps({"actors": actors}))


def test_actor_trust_keyless_unchanged(tmp_path, keyless):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    root = tmp_path / "o"
    (root / "p1_fingerprinting").mkdir(parents=True)
    (root / "p1_fingerprinting" / "actors.json").write_text(json.dumps({"actors": [
        {"name": "Owner", "jev": {"trustLevel": {"decisionId": "JEV-x", "answer": "trusted",
                                                "confidence": 0.9}}}]}))
    repo = write(tmp_path / "r", {"src/A.sol": "contract A {}\n"})
    d = run_scope_recon(repo, output_dir=root / "p0_scoping", skip_tools=True).to_dict()
    assert d["actors"] == [] and d["assumptions"] == [] and "jev" not in d


def test_actor_trust_seeded_from_p1_and_intake_values_kept(tmp_path, stub):
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    root = tmp_path / "o"
    _p1_actor_answers(root, {"Owner": ("trusted", 0.9), "Keeper": ("trusted", 0.9),
                             "Relayer": ("untrusted", 0.5)}, stub)
    (root / "p0_scoping").mkdir(parents=True)
    (root / "p0_scoping" / "scope.json").write_text(json.dumps({
        "actors": [{"name": "Keeper", "trustLevel": "semi-trusted", "powers": ["poke"]}],
        "assumptions": ["Oracles are honest"]}))
    stub.policy = lambda s, n, q: 0.9  # in-scope / upgrade questions of the re-run
    repo = write(tmp_path / "r", {"src/A.sol": "contract A {}\n"})
    d = run_scope_recon(repo, output_dir=root / "p0_scoping", skip_tools=True).to_dict()
    actors = {a["name"]: a for a in d["actors"]}
    assert actors["Owner"]["trustLevel"] == "trusted"
    assert actors["Owner"]["jev"]["trustLevel"]["decisionId"].startswith("JEV-")
    assert actors["Keeper"]["trustLevel"] == "semi-trusted" and "jev" not in actors["Keeper"]
    assert "Relayer" not in actors  # unsure: nothing is filled
    assert "Oracles are honest" in d["assumptions"]
    assert "Owner is trusted to ownerPower" in d["assumptions"]
    assert d["jev"]["assumptions"][0]["text"] == "Owner is trusted to ownerPower"
    (root / "p0_scoping" / "scope.json").write_text(json.dumps(d))
    assert_ids_resolve(root)
