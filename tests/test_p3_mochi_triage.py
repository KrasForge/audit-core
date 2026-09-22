"""p3: thirteen ways the triage phase produced a clean-looking wrong answer.

Found on Web3Bugs 042 (Code4rena Mochi, Oct 2021). 3587 findings across 92 runs,
and the two numbers that mattered were both fabrications: slither reported 0 on a
codebase with 118 real findings, and 2322 "confirmed leads" out of 3587 findings
on a corpus that is ~90% style and gas noise.

The most instructive one is #3576. The failure was **location-dependent**: the
repo's own parent directory is named `042_mochi-contest`, the substring `test/`
occurs inside `042_mochi-con*test/*`, and slither matches `--filter-paths`
entries as unanchored regexes against ABSOLUTE paths. Same repo, same
audit-core, moved one directory up: 380 findings instead of 0.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.phase_closure import DEGRADED, ERRORED, status_after_run
from audit_core.phases.p3_automated_triage.array_length_scan import (
    constant_index_out_of_bounds,
)
from audit_core.phases.p3_automated_triage.codeless_call_scan import (
    find_codeless_call_issues,
)
from audit_core.phases.p3_automated_triage.cross_referencing import is_style_or_gas
from audit_core.phases.p3_automated_triage.ethvalue_scan import find_ethvalue_issues
from audit_core.phases.p3_automated_triage.mev_scan import find_mev_issues
from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
    anchored_filters,
    foundry_remappings,
    mythril_execution_timeout,
    parse_pyrometer_box,
)
from audit_core.phases.p3_automated_triage.triage_workflow import _is_audit_artefact
from audit_core.runner import _fit_lines

# ── #3576 — a filter that matched outside the repository ────────────────


class TestPathFilterAnchoring:

    ROOT = "/home/ik/audit-targets/web3bugs/targets/042_mochi-contest/code"

    def _pattern(self):
        return re.compile("|".join(anchored_filters(
            ["test/", "mock/", "node_modules/", "out/"], Path(self.ROOT))))

    def test_the_repos_own_name_no_longer_filters_it(self):
        """`test/` occurs inside `042_mochi-con*test/*`, so every finding in the
        tree matched and slither reported `0 result(s) found`, `returnCode: 0`,
        `status: ok`, no `coverageLimitation`. slither was the sole detector for
        three real bugs on that target."""
        assert not self._pattern().search(
            f"{self.ROOT}/projects/mochi-core/contracts/MochiEngine.sol")

    def test_a_real_test_directory_is_still_filtered(self):
        pat = self._pattern()
        assert pat.search(f"{self.ROOT}/test/Smoke.t.sol")
        assert pat.search(f"{self.ROOT}/projects/a/test/X.sol")
        assert pat.search(f"{self.ROOT}/node_modules/@oz/ERC20.sol")

    def test_an_absolute_filter_is_left_alone(self):
        assert anchored_filters(["/abs/x/"], Path(self.ROOT)) == ["/abs/x/"]


# ── #3577 — the field the review queue actually declares ────────────────


def test_the_review_queue_key_is_entry_point():
    """Entry-point identity remains available alongside optional source paths."""
    from audit_core.models import ReviewQueueEntry

    fields = ReviewQueueEntry.__dataclass_fields__
    assert "entryPoint" in fields
    assert "file" in fields and "locator" not in fields


def test_prioritise_targets_reads_the_review_queue(tmp_path):
    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        prioritise_targets,
    )

    p2 = tmp_path / "p2_threat_modeling"
    p2.mkdir(parents=True)
    (p2 / "threat-model.json").write_text(json.dumps({"reviewQueue": [
        {"priority": 1, "entryPoint": "projects/a/contracts/MochiVault.sol"},
    ]}))
    files = ["projects/a/contracts/Mochi.sol",
             "projects/a/contracts/MochiVault.sol"]
    assert prioritise_targets(files, output_dir=tmp_path)[0].endswith(
        "MochiVault.sol")


# ── #3578 — a monorepo's remappings live in foundry.toml ────────────────


class TestFoundryRemappings:

    def test_an_in_repo_prefix_is_read(self, tmp_path):
        """`@mochifi/library/=projects/mochi-library/` maps a prefix onto the
        target's OWN tree, so the `node_modules/`/`lib/` synthesiser
        structurally cannot produce it — and this target ships no
        `remappings.txt`. wake and 4naly3er both died at import resolution."""
        (tmp_path / "foundry.toml").write_text(
            '[profile.default]\nremappings = [\n'
            '  "@mochifi/library/=projects/mochi-library/",\n'
            '  "forge-std/=lib/forge-std/src/",\n]\n')
        assert ("@mochifi/library/", "projects/mochi-library/") in (
            foundry_remappings(tmp_path))

    def test_a_repo_without_the_file_says_nothing(self, tmp_path):
        assert foundry_remappings(tmp_path) == []


class TestDiagnosticTruncation:

    def test_no_retained_line_is_cut_from_the_left(self):
        """The slice ran AFTER the join, so the first surviving line was
        decapitated mid-word: an artefact read `"ocations:"` because "Searched
        the following l" had been cut, and with it the line naming the missing
        file."""
        lines = [f"line {i}: " + "x" * 70 for i in range(5)]
        out = _fit_lines(lines, 200)
        for line in out.splitlines():
            assert line.startswith("line "), line

    def test_a_single_over_long_line_keeps_its_head(self):
        out = _fit_lines(["File not found. Searched: " + "y" * 400], 60)
        assert out.startswith("File not found.")
        assert len(out) <= 60


# ── #3579 — a constant bound is not a bound ────────────────────────────


class TestMevScan:

    BAD = ("contract F { function d() external { uniswapRouter."
           "swapExactTokensForTokens(share, 1, path, address(this), "
           "type(uint256).max); } }")

    def test_a_literal_one_is_a_no_bound_sentinel(self):
        """A hardcoded constant minimum-out cannot scale with the trade size.
        `mev_scan` located the call site and the correct argument and then
        failed on a one-character comparison against "0"; `slippage_scan`
        correctly stayed silent (its charter is a bound COMPUTED from a spot
        read), so a non-zero constant fell between the two charters."""
        shapes = {i.shape for i in find_mev_issues([("F.sol", self.BAD)])}
        assert "missing-slippage" in shapes

    def test_an_unbounded_deadline_is_flagged(self):
        shapes = {i.shape for i in find_mev_issues([("F.sol", self.BAD)])}
        assert "unprotected-deadline" in shapes

    def test_parameterised_bounds_stay_quiet(self):
        good = ("contract F { function d(uint256 minOut, uint256 deadline) "
                "external { uniswapRouter.swapExactTokensForTokens("
                "amt, minOut, path, msg.sender, deadline); } }")
        assert find_mev_issues([("F.sol", good)]) == []


# ── #3580 — the detector's own canonical case ──────────────────────────


class TestCodelessCall:

    def test_a_cast_receiver_is_read(self):
        """A low-level call on an interface-typed variable ALWAYS needs the
        cast, so every SafeERC20-style transfer primitive was invisible.
        `CheapERC20` is what `MochiVault` moves all collateral with, and a call
        to a codeless address returns success with empty returndata."""
        src = ("library CheapERC20 { function cheapTransfer(IERC20 asset, "
               "address to, uint v) internal {\n"
               "  (bool ok, bytes memory data) = address(asset).call("
               "abi.encodeWithSelector(IERC20.transfer.selector, to, v));\n"
               "  require(ok && (data.length == 0 || abi.decode(data, (bool))));"
               " } }")
        assert [i.shape for i in find_codeless_call_issues([("C.sol", src)])] == [
            "unchecked-call-target-existence"]

    def test_address_this_is_still_excluded(self):
        src = ("contract C { function f() internal {\n"
               "  (bool ok, ) = address(this).call(abi.encodeWithSelector(s));\n"
               "  require(ok); } }")
        assert find_codeless_call_issues([("C.sol", src)]) == []


# ── #3581 — an ERC-20 transfer is not an ETH egress path ────────────────


class TestLockedEther:

    def test_a_token_transfer_does_not_veto_locked_ether(self):
        """The bare `.transfer(` match resolved the ambiguity in the direction
        that SUPPRESSES findings, and every DeFi contract that holds tokens has
        one — so `locked-ether` could only fire on a contract that touches no
        tokens at all."""
        src = ("contract T { IERC20 tok;\n  receive() external payable {}\n"
               "  function drain() external { tok.transfer(msg.sender, 1); } }")
        assert [i.shape for i in find_ethvalue_issues([("T.sol", src)])] == [
            "locked-ether"]

    def test_a_real_eth_send_still_vetoes(self):
        src = ("contract T { IERC20 tok;\n  receive() external payable {}\n"
               "  function drain() external { tok.transfer(msg.sender, 1); }\n"
               "  function sweep() external { "
               "payable(owner).transfer(address(this).balance); } }")
        assert find_ethvalue_issues([("T.sol", src)]) == []

    def test_a_one_argument_send_vetoes_too(self):
        src = ("contract T { receive() external payable {}\n"
               "  function s() external { "
               "require(payable(owner).send(address(this).balance)); } }")
        assert find_ethvalue_issues([("T.sol", src)]) == []


# ── #3582 — two literals compared ──────────────────────────────────────


class TestConstantOutOfBounds:

    def test_the_referral_pool_is_bricked(self):
        """`new address[](2)` then `path[2]` reverts `Panic(0x32)` every call,
        and it is the only function that pays referral rewards out of that pool
        — so every fee ever accrued is unrecoverable while `addReward` keeps
        crediting. Solidity does not constant-fold memory-array bounds."""
        body = ("{ address[] memory path = new address[](2);\n"
                "  path[0] = a; path[1] = b; path[2] = c; }")
        assert [(n, ln, i) for n, ln, i, _ in
                constant_index_out_of_bounds(body)] == [("path", 2, 2)]

    def test_an_in_bounds_write_is_quiet(self):
        body = ("{ address[] memory p = new address[](3);"
                " p[0]=a; p[1]=b; p[2]=c; }")
        assert constant_index_out_of_bounds(body) == []

    def test_a_runtime_length_is_undecidable_and_left_alone(self):
        body = "{ uint256[] memory xs = new uint256[](n); xs[9] = 1; }"
        assert constant_index_out_of_bounds(body) == []

    def test_a_reassignment_makes_the_length_unsound(self):
        body = ("{ address[] memory p = new address[](2);"
                " p = other; p[5] = c; }")
        assert constant_index_out_of_bounds(body) == []

    def test_sibling_branches_declaring_one_name_are_separate_arrays(self):
        """#3789 — this pass shares its resolution with the p1
        `unreachable-drain` template, which reported two `high`/`high` findings
        against correct DeltaPrime code by folding every declaration of a name
        into one length. Only p1 saw a whole file, so only p1 fired, but the
        flat map was in both copies."""
        body = ("{ if (flag) { bytes32[] memory s = new bytes32[](3);"
                "   s[0]=a; s[1]=b; s[2]=c; }"
                " else { bytes32[] memory s = new bytes32[](2);"
                "   s[0]=a; s[1]=b; } }")
        assert constant_index_out_of_bounds(body) == []

    def test_an_inner_block_shadow_does_not_shrink_the_outer_array(self):
        body = ("{ uint256[] memory xs = new uint256[](5);"
                " if (flag) { uint256[] memory xs = new uint256[](2);"
                "   xs[1] = 1; }"
                " xs[4] = 1; }")
        assert constant_index_out_of_bounds(body) == []

    def test_a_comparison_is_not_a_write(self):
        body = "{ address[] memory p = new address[](2); if (p[2] == a) {} }"
        assert constant_index_out_of_bounds(body) == []


# ── #3583 — once a file is interesting, every nit in it is a lead ───────


class TestPromotionClassGate:

    def test_style_and_gas_rows_are_recognised(self):
        """1823 rows were promoted in one pass, `suspicious` went to 0, and 847
        of the 2322 confirmed leads were pure style/gas — 373 missing-NatSpec
        warnings confirmed because they live in a file a p2 hypothesis
        mentions."""
        for det in ("use-natspec", "gas-custom-errors", "explicit-types",
                    "no-global-import", "literal-instead-of-constant",
                    "code-hygiene-misused-custom-error",
                    "solidity.performance.use-custom-error-not-require"):
            assert is_style_or_gas(det), det

    def test_a_real_bug_class_is_not_style(self):
        for det in ("reentrancy-eth", "unchecked-transfer",
                    "controlled-delegatecall", "arbitrary-send-eth",
                    "divide-before-multiply"):
            assert not is_style_or_gas(det), det


# ── #3584 — one knob, one meaning ──────────────────────────────────────


class TestMythrilTimeout:

    def test_the_execution_budget_is_inside_the_kill_timer(self):
        """`--timeout-per-target 240` produced `timeout 240 myth analyze …
        --execution-timeout 300`, so a target that used its full budget was
        killed with NO OUTPUT rather than getting mythril's own partial
        report."""
        for budget in (60, 240, 600, 3600):
            assert mythril_execution_timeout(budget) < budget

    def test_a_tiny_budget_still_leaves_time_to_explore(self):
        assert mythril_execution_timeout(20) == 30

    def test_a_malformed_budget_falls_back(self):
        assert mythril_execution_timeout("x") == 570  # type: ignore[arg-type]


# ── #3585 — one boolean, four producers ────────────────────────────────


class TestLedgerAttribution:

    def _artifact(self, out: Path, runs: list[dict]) -> Path:
        d = out / "p3_automated_triage"
        d.mkdir(parents=True, exist_ok=True)
        (d / "static-analysis.json").write_text(
            json.dumps({"degraded": True, "runs": runs}))
        return out

    ROWS = [
        {"tool": "wake", "status": "error", "error": "rc 2"},
        {"tool": "solhint", "status": "ok"},
        {"tool": "semgrep", "status": "ok"},
        {"tool": "mythril", "status": "ok"},
    ]

    def test_the_failing_producer_is_the_one_graded(self, tmp_path):
        """This class is about ATTRIBUTION: the producer that owns the failing
        row is the one graded, and it still is.

        The grade for `wake` failing while `solhint` succeeded is `degraded`
        rather than `errored` since #3692 — same complaint as #3585's own
        ("p3 reported `open 7` on a run where ~85 of 92 tools succeeded, and an
        uninformative gate gets waived by habit"), one level further in: #3585
        stopped one producer's failure from condemning the other three, and
        #3692 stops one sub-tool's failure from condemning the eight that
        worked. `test_every_owned_row_failed_is_still_errored` below holds the
        line that matters.
        """
        self._artifact(tmp_path, self.ROWS)
        assert status_after_run(
            "standard_static_analyzers", tmp_path) == DEGRADED

    def test_every_owned_row_failed_is_still_errored(self, tmp_path):
        """MUST NOT REGRESS. Partial coverage is accounted; NO coverage is not,
        because a producer whose analyzers all died writes zero findings shaped
        exactly like a clean scan. (#3311)"""
        self._artifact(tmp_path, [
            {"tool": "wake", "status": "error", "error": "rc 2"},
            {"tool": "solhint", "status": "error", "error": "rc 2"},
        ])
        assert status_after_run(
            "standard_static_analyzers", tmp_path) == ERRORED

    def test_its_siblings_are_not(self, tmp_path):
        """All four p3 aggregates map to the SAME artefact and read the SAME
        file-level boolean, so once any producer set it every one that ran
        AFTERWARDS was errored regardless of its own outcome. The
        order-dependence proved it: p3 reported `open 7` on a run where ~85 of
        92 tools succeeded, and an uninformative gate gets waived by habit."""
        self._artifact(tmp_path, self.ROWS)
        assert status_after_run("custom_pattern_matching", tmp_path) == "ran"
        assert status_after_run("mythril_analysis", tmp_path) == "ran"

    def test_a_producer_that_wrote_nothing_still_honours_the_flag(self, tmp_path):
        """With no rows of its own there is no per-producer evidence, so the
        file-level flag is the only signal there is. (#3311)"""
        self._artifact(tmp_path, [])
        assert status_after_run(
            "standard_static_analyzers", tmp_path) == ERRORED

    def test_an_internally_invoked_tool_is_accounted_for(self):
        """`triage_output` imports and calls `cross_referencing` directly, and
        ledger recording happens at the CLI/MCP dispatch layer — so nothing
        stamped the ledger for a tool reached that way and the p3 surface could
        never reconcile."""
        from audit_core.phase_surface import SATISFIED_BY

        assert "cross_referencing" in SATISFIED_BY.get("triage_output", ())


# ── #3743 — the fourth aggregate ────────────────────────────────────────


class TestScanAllOwnsItsOwnRows:
    """#3585 gave three of the four p3 aggregates a `RUN_OWNED` entry, and the
    fourth — `scan_all` — kept reading the shared file-level `degraded` flag.

    On the Datamine run its own 64 detector rows were ALL `ok`, `4naly3er`
    aborted inside `standard_static_analyzers` and set the shared flag, and
    `scan_all` was graded `errored`. Because `errored` is outside `ACCOUNTED`,
    `_phase_closure` never reached the `SATISFIED_BY` credit line, so the ~65
    detectors `scan_all` is the only runner for stayed open as well: p3 read
    `accounted 26 · open 66` on a phase that had done its work.
    """

    def _artifact(self, out: Path, own_status: str = "ok") -> None:
        from audit_core.phases.p3_automated_triage.scan_all import registered_tools

        rows: list[dict] = [
            {"tool": t, "status": own_status} for t in registered_tools()]
        # Someone ELSE's failure sets the shared file-level flag.
        rows += [
            {"tool": "slither", "status": "ok"},
            {"tool": "4naly3er", "status": "error", "error": "process.abort"},
        ]
        d = out / "p3_automated_triage"
        d.mkdir(parents=True, exist_ok=True)
        (d / "static-analysis.json").write_text(
            json.dumps({"degraded": True, "runs": rows}))

    def test_all_own_rows_ok_is_ran_despite_the_shared_flag(self, tmp_path):
        self._artifact(tmp_path)
        assert status_after_run("scan_all", tmp_path) == "ran"

    def test_the_producer_that_set_the_flag_is_still_the_one_graded(self, tmp_path):
        self._artifact(tmp_path)
        assert status_after_run(
            "standard_static_analyzers", tmp_path) == DEGRADED

    def test_every_own_row_failed_is_still_errored(self, tmp_path):
        """MUST NOT REGRESS. Ownership attribution is not a licence to close a
        producer that decided nothing. (#3311)"""
        self._artifact(tmp_path, own_status="error")
        assert status_after_run("scan_all", tmp_path) == ERRORED

    def test_no_rows_of_its_own_still_honours_the_flag(self, tmp_path):
        d = tmp_path / "p3_automated_triage"
        d.mkdir(parents=True)
        (d / "static-analysis.json").write_text(
            json.dumps({"degraded": True, "runs": []}))
        assert status_after_run("scan_all", tmp_path) == ERRORED

    def test_its_members_are_credited_once_it_is_accounted(self, tmp_path):
        """The half that made the misgrade cost 66 tools rather than one."""
        from audit_core import phase_closure as pc

        self._artifact(tmp_path)
        status = status_after_run("scan_all", tmp_path)
        ledger = {"runs": {"scan_all": {"status": status, "phase": "p3"}}}
        closure = pc._phase_closure(ledger, "p3")
        assert closure.accounted > 60
        assert "scan_all" not in closure.open_tools

    def test_ownership_is_derived_not_hardcoded(self):
        """The three hardcoded entries are arguably why the fourth was missed;
        `scan_all`'s membership changes every time a detector is added."""
        from audit_core.phase_closure import run_owned
        from audit_core.phases.p3_automated_triage.scan_all import registered_tools

        owned = run_owned("scan_all")
        assert owned is not None
        assert owned[0] == "p3_automated_triage/static-analysis.json"
        assert owned[1] == tuple(registered_tools())


# ── #3586 — a provenance anchor is not a review target ──────────────────


class TestProvenancePaths:

    def test_the_anchor_follows_the_output_dir(self, tmp_path):
        """#3509 made the output dir a SIBLING of the target; the literal was
        written when it was assumed to be in-repo. A `file` that answers "where
        did this claim come from?" with a WRONG answer is worse than one that
        answers with an empty one."""
        from audit_core.phases.p3_automated_triage.process_defect_scan import (
            _INTAKE_REL,
            provenance_path,
        )
        out = tmp_path / "code-audit-output"
        assert provenance_path(_INTAKE_REL, out) == str(out / _INTAKE_REL)

    def test_an_artefact_is_never_a_review_target(self):
        assert _is_audit_artefact("/x/code-audit-output/p0_scoping/intake.json")
        assert _is_audit_artefact("audit-output/p0_scoping/intake.json")

    def test_target_source_still_is(self):
        assert not _is_audit_artefact("projects/a/contracts/MochiVault.sol")
        assert not _is_audit_artefact("src/config.json")


# ── #3587 / #3588 — scope and a parser that read nothing ───────────────


def test_c4udit_takes_the_in_scope_list():
    """The last wrapper with no scope: handed the repo root, it walked `lib/`
    and `node_modules/` and reported `pathFilters: []` by construction."""
    import inspect

    from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
        run_c4udit,
    )
    assert "sol_files" in inspect.signature(run_c4udit).parameters


class TestPyrometerParser:

    #: A real diagnostic ABOUT the contract, in pyrometer's box layout.
    RAW = (
        "\x1b[31mError:\x1b[0m Unchecked subtraction may underflow\n"
        "    \x1b[38;5;246m╭\x1b[38;5;246m─\x1b[38;5;246m[\x1b[0m"
        "/x/projects/mochi-library/contracts/Float.sol:29:90\x1b[38;5;246m]\x1b[0m\n"
        " 29 │ ... \x1b[38;5;249mf\x1b[0m\x1b[38;5;249mu\x1b[0m\n"
    )

    #: The same layout, but the diagnostic's subject is pyrometer ITSELF, and
    #: it renders one box per span it touched. This is the shape that filled
    #: two thirds of a phase with one string. (#3645)
    CRASH = (
        "Error: Graph IR Error: Node type confusion. This is potentially a bug. "
        "Please report it\n"
        "    ╭─[/x/T.sol:10:1]\n"
        "    ├─[/x/T.sol:11:1]\n"
        "    ├─[/x/T.sol:12:1]\n"
    )

    def test_the_box_drawing_output_is_read(self):
        """The old pattern expects `error: path.sol:29` on ONE line. pyrometer
        emits the severity and the location on different lines with every
        character wrapped in colour escapes, so it could not match under any
        input — 900 KB of diagnostics parsed to zero findings. Same failure
        already fixed for wake; pyrometer was left on the text parser."""
        found = parse_pyrometer_box(self.RAW)
        assert len(found) == 1
        assert found[0].file.endswith("Float.sol")
        assert found[0].line == 29
        assert found[0].rawSeverity == "error"

    def test_plain_output_yields_nothing(self):
        assert parse_pyrometer_box("DONE ANALYZING IN: 0ms.") == []

    def test_a_crash_is_not_a_finding_about_the_contract(self):
        """pyrometer prints its own Graph IR failures under the `Error:`
        header, and `_PYRO_SEV_MAP` grades a native `error` as High. So a
        tool-health signal was filed as a High-severity property of the audited
        code, on every line it happened to render. (#3645)"""
        assert parse_pyrometer_box(self.CRASH) == []

    def test_one_finding_per_diagnostic_not_per_rendered_row(self):
        """`╭` opens a box; `├` is a continuation row of the SAME diagnostic.
        The old loop emitted one finding per row, so two crashes on a 476-line
        contract became 1816 identical Highs — 67% of the phase's output."""
        multi = self.CRASH.replace(
            "Graph IR Error: Node type confusion. This is potentially a bug. "
            "Please report it",
            "Unchecked subtraction may underflow")
        found = parse_pyrometer_box(multi)
        assert len(found) == 1
        assert found[0].line == 10
        assert "spans 3 locations" in found[0].description

    def test_two_diagnostics_stay_two_findings(self):
        """Grouping must not collapse distinct diagnostics — the fix for
        over-reporting must not become under-reporting."""
        found = parse_pyrometer_box(
            "Error: first problem\n    ╭─[/x/T.sol:10:1]\n"
            "Warning: second problem\n    ╭─[/x/T.sol:40:1]\n")
        assert [(f.line, f.rawSeverity) for f in found] == [
            (10, "error"), (40, "warn")]

    def test_the_internal_error_guard_matches_what_pyrometer_says(self):
        """The guard's literal was `This is a bug.`, which pyrometer never
        emits, so `run_pyrometer`'s whole escalation path was dead code and the
        row read `status: ok, error: ""` on a run that analysed nothing."""
        from audit_core.phases.p3_automated_triage.standard_static_analyzers import (
            _PYRO_INTERNAL_ERROR_RE,
        )
        assert _PYRO_INTERNAL_ERROR_RE.search(
            "This is potentially a bug, but more likely a variable name is "
            "mistyped.")
        assert _PYRO_INTERNAL_ERROR_RE.search("This is potentially a bug.")
        assert _PYRO_INTERNAL_ERROR_RE.search("This is a bug.")
