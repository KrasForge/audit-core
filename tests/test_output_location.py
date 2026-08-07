"""The audit output tree lives outside the target repo. (#3509)

Three of the six state machines `state_machine_analysis` produced on one target
were attributed to

    audit-output/p1_fingerprinting/visualizations/flattened/…Swivel.flat.sol

a file audit-core had written itself, one phase earlier. Every machine was
double-counted, the flattened ones were labelled with the FIRST contract in the
flattened file, and the set grows with every phase that writes a flattened
artifact.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.output_location import (
    DEFAULT_OUTPUT_DIR,
    default_output_dir,
    legacy_output_dir,
)


class TestTheDefaultIsOutsideTheRepo:
    def test_it_is_a_sibling_named_after_the_repo(self, tmp_path: Path):
        repo = tmp_path / "code"
        repo.mkdir()
        assert default_output_dir(repo) == tmp_path / "code-audit-output"

    def test_no_walk_of_the_repo_can_reach_it(self, tmp_path: Path):
        repo = tmp_path / "code"
        repo.mkdir()
        out = default_output_dir(repo)
        out.mkdir(parents=True)
        (out / "flat.sol").write_text("contract Flat {}\n")
        # The property that removes the whole class: whatever a producer does,
        # rglob over the target cannot see audit-core's own artifacts.
        assert list(repo.rglob("*.sol")) == []

    def test_two_targets_do_not_collide(self, tmp_path: Path):
        a, b = tmp_path / "alpha", tmp_path / "beta"
        a.mkdir()
        b.mkdir()
        assert default_output_dir(a) != default_output_dir(b)

    def test_the_directory_name_constant_is_unchanged(self):
        # Still the name an explicit relative `--output-dir audit-output` means.
        assert DEFAULT_OUTPUT_DIR == "audit-output"


class TestAnAuditInProgressDoesNotMove:
    """A run in progress must not silently relocate: its artifacts
    cross-reference each other by path."""

    def test_an_in_repo_tree_holding_a_run_keeps_being_used(self, tmp_path: Path):
        repo = tmp_path / "code"
        legacy = legacy_output_dir(repo)
        (legacy / "p0_scoping").mkdir(parents=True)
        (legacy / "p0_scoping" / "scope.json").write_text("{}")
        assert default_output_dir(repo) == legacy

    def test_an_empty_in_repo_tree_does_not_pin_the_location(self, tmp_path: Path):
        # `mkdir` alone is not a run to preserve.
        repo = tmp_path / "code"
        legacy_output_dir(repo).mkdir(parents=True)
        assert default_output_dir(repo) == tmp_path / "code-audit-output"

    def test_a_missing_repo_still_resolves(self, tmp_path: Path):
        assert default_output_dir(tmp_path / "gone") == tmp_path / "gone-audit-output"


class TestBothEntrypointsAgree:
    def test_the_cli_and_the_mcp_server_resolve_the_same_root(self, tmp_path: Path):
        from audit_core.mcp_server import _resolve

        repo = tmp_path / "code"
        repo.mkdir()
        _r, o = _resolve(str(repo), None)
        assert o == default_output_dir(repo).resolve()

    def test_an_explicit_output_dir_still_wins(self, tmp_path: Path):
        from audit_core.mcp_server import _resolve

        repo = tmp_path / "code"
        repo.mkdir()
        explicit = tmp_path / "elsewhere"
        _r, o = _resolve(str(repo), str(explicit))
        assert o == explicit.resolve()
