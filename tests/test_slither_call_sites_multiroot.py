"""Every remaining `slither .` call site sweeps all project roots — #3774.

Four instances of this defect were fixed one wrapper at a time (#3729 in
``standard_static_analyzers`` / ``mythril_analysis`` / ``smtchecker``, #3732 in
``taint_datalog``); twelve were left. Each of these tests asserts, per module,
that the wrapper now issues one invocation PER Solidity project root rather than
one ``slither .`` with ``cwd=repo`` — which on a manifest-less multi-project
export compiles nothing at all and is saved as an empty result.

The tests are deliberately at the wrapper level rather than at
:func:`sweep_slither`: the shared helper being correct is what
``test_slither_multiroot.py`` pins, and what broke here is a call site not
reaching it.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from audit_core import slither_multiroot

_OWNABLE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract Ownable { address public owner; }
"""


@pytest.fixture
def multiroot(tmp_path: Path) -> Path:
    """Two independent explorer-export project roots, no manifest anywhere."""
    for name, contract in (("ProjA", "AlphaVault"), ("ProjB", "BetaVault")):
        root = tmp_path / "contracts" / name
        (root / "contracts").mkdir(parents=True)
        (root / "@openzeppelin" / "contracts" / "access").mkdir(parents=True)
        (root / "@openzeppelin" / "contracts" / "access" / "Ownable.sol"
         ).write_text(_OWNABLE)
        (root / "contracts" / f"{contract}.sol").write_text(
            "// SPDX-License-Identifier: MIT\n"
            "pragma solidity ^0.8.0;\n"
            'import "@openzeppelin/contracts/access/Ownable.sol";\n'
            f"contract {contract} is Ownable {{ uint256 public bal; }}\n"
        )
    return tmp_path


@pytest.fixture
def slither_cwds(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    """Record the cwd of every slither invocation the sweep makes."""
    seen: list[Path] = []

    def _run(cmd, cwd, timeout=600, **kwargs):
        seen.append(Path(cwd))
        return subprocess.CompletedProcess(
            args=cmd, returncode=0,
            stdout=f"INFO:Slither:{cmd[1]} analyzed (2 contracts)\n", stderr="")

    monkeypatch.setattr(slither_multiroot, "which", lambda _n: True)
    monkeypatch.setattr(slither_multiroot, "run", _run)
    monkeypatch.setattr(slither_multiroot, "slither_compile_flags", lambda _r: [])
    return seen


@pytest.fixture
def slither_json_cwds(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    """The same, for the call sites that go through ``run_slither_json``."""
    seen: list[Path] = []

    def _run_json(cmd, repo, *, output_dir, raw_name, timeout=600):
        seen.append(Path(repo))
        return subprocess.CompletedProcess(
            args=cmd, returncode=0,
            stdout=f"INFO:Slither:{cmd[1]} analyzed (2 contracts)\n",
            stderr="",
        ), '{"results": {"printers": []}}'

    monkeypatch.setattr(slither_multiroot, "which", lambda _n: True)
    monkeypatch.setattr(slither_multiroot, "slither_compile_flags", lambda _r: [])
    monkeypatch.setattr("audit_core.runner.run_slither_json", _run_json)
    return seen


def _roots(seen: list[Path]) -> list[str]:
    return sorted({p.name for p in seen})


# ── Phase 1 ────────────────────────────────────────────────────────────────

def test_control_plane_scan_prints_from_every_root(
    multiroot: Path, slither_cwds: list[Path], monkeypatch: pytest.MonkeyPatch,
) -> None:
    from audit_core.phases.p1_fingerprinting import control_plane_scan

    monkeypatch.setattr(control_plane_scan, "which", lambda _n: True)
    out = control_plane_scan._run_slither_printer(multiroot, "vars-and-auth")

    assert _roots(slither_cwds) == ["ProjA", "ProjB"]
    assert "=== slither: contracts/ProjA :: . ===" in (out or "")
    assert "=== slither: contracts/ProjB :: . ===" in (out or "")


def test_surface_scan_human_summary_covers_every_root(
    multiroot: Path, slither_cwds: list[Path], monkeypatch: pytest.MonkeyPatch,
) -> None:
    from audit_core.phases.p1_fingerprinting import surface_scan

    monkeypatch.setattr(surface_scan, "which", lambda _n: True)
    surface_scan._run_slither_summary(multiroot)

    assert _roots(slither_cwds) == ["ProjA", "ProjB"]


def test_value_flow_scan_call_graph_covers_every_root(
    multiroot: Path, slither_cwds: list[Path], monkeypatch: pytest.MonkeyPatch,
) -> None:
    from audit_core.phases.p1_fingerprinting import value_flow_scan

    monkeypatch.setattr(value_flow_scan, "which", lambda _n: True)
    value_flow_scan._run_slither_call_graph(multiroot)

    assert _roots(slither_cwds) == ["ProjA", "ProjB"]


def test_storage_layout_viz_variable_order_covers_every_root(
    multiroot: Path, slither_cwds: list[Path], monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from audit_core.phases.p1_fingerprinting import storage_layout_viz

    monkeypatch.setattr(storage_layout_viz, "which", lambda _n: True)
    entry = storage_layout_viz.run_slither_storage_order(
        multiroot, tmp_path / "viz")

    assert _roots(slither_cwds) == ["ProjA", "ProjB"]
    # A sweep in which every root analysed something must still yield the map
    # entry — before the fix the rc-!=0 guard returned None and `storageMaps`
    # carried no slither entry at all.
    assert entry is not None and entry.tool == "slither"


def test_source_level_arch_viz_dot_printer_covers_every_root(
    multiroot: Path, slither_cwds: list[Path], monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from audit_core.phases.p1_fingerprinting import source_level_arch_viz

    monkeypatch.setattr(source_level_arch_viz, "which", lambda _n: True)
    source_level_arch_viz.run_slither_call_graph(multiroot, tmp_path / "viz")

    assert _roots(slither_cwds) == ["ProjA", "ProjB"]


def test_dot_files_are_collected_from_where_slither_writes_them(
    multiroot: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """slither prefixes its .dot with the TARGET, not with the cwd.

    A whole-project run drops them in the cwd; a per-file run drops them beside
    the source. A collector watching only the root sees nothing from the
    per-file half, reports "produced no .dot files", and leaves the files in
    the target tree where the next run's snapshot treats them as pre-existing.
    """
    from audit_core.phases.p1_fingerprinting import source_level_arch_viz

    def _run(cmd, cwd, timeout=600, **kwargs):
        target = Path(cwd) / cmd[1]
        if cmd[1] == ".":
            (target / f"{Path(cwd).name}-graph.dot").write_text("digraph {}\n")
        else:
            target.with_suffix(".sol.call-graph.dot").write_text("digraph {}\n")
        return subprocess.CompletedProcess(
            args=cmd, returncode=0,
            stdout="INFO:Slither:. analyzed (2 contracts)\n", stderr="")

    monkeypatch.setattr(slither_multiroot, "which", lambda _n: True)
    monkeypatch.setattr(slither_multiroot, "run", _run)
    monkeypatch.setattr(slither_multiroot, "slither_compile_flags", lambda _r: [])
    monkeypatch.setattr(source_level_arch_viz, "which", lambda _n: True)

    out_dir = tmp_path.parent / "viz-out"
    entry = source_level_arch_viz.run_slither_call_graph(multiroot, out_dir)

    assert entry is not None
    assert entry.format == "dot"
    # Both roots' graphs are in the one destination file the caller returns,
    # and neither .dot was left behind in the target tree.
    assert not list(multiroot.rglob("*.dot"))


# ── Phase 3 ────────────────────────────────────────────────────────────────

def test_viz_arch_extraction_cfg_covers_every_root(
    multiroot: Path, slither_cwds: list[Path], monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from audit_core.phases.p3_automated_triage import viz_arch_extraction

    monkeypatch.setattr(viz_arch_extraction, "which", lambda _n: True)
    viz_arch_extraction.run_slither_cfg(multiroot, tmp_path / "viz")

    assert _roots(slither_cwds) == ["ProjA", "ProjB"]


def test_viz_arch_extraction_dfg_covers_every_root(
    multiroot: Path, slither_cwds: list[Path], monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    from audit_core.phases.p3_automated_triage import viz_arch_extraction

    monkeypatch.setattr(viz_arch_extraction, "which", lambda _n: True)
    viz_arch_extraction.run_slither_dfg(multiroot, tmp_path / "viz")

    assert _roots(slither_cwds) == ["ProjA", "ProjB"]


def test_cross_referencing_printers_cover_every_root(
    multiroot: Path, slither_json_cwds: list[Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from audit_core.phases.p3_automated_triage import cross_referencing

    monkeypatch.setattr("audit_core.runner.which", lambda _n: True)
    cross_referencing.run_slither_printers(multiroot)

    assert _roots(slither_json_cwds) == ["ProjA", "ProjB"]


def test_custom_detector_covers_every_root_and_anchors_its_findings(
    multiroot: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from audit_core.phases.p3_automated_triage import custom_pattern_matching

    seen: list[Path] = []

    def _run_json(cmd, repo, *, output_dir, raw_name, timeout=600):
        seen.append(Path(repo))
        payload = (
            '{"results": {"detectors": [{"check": "suicidal", "impact": "High",'
            ' "confidence": "High", "description": "x", "elements": [{'
            '"source_mapping": {"filename_relative": "contracts/V.sol",'
            ' "lines": [7]}}]}]}}'
        )
        return subprocess.CompletedProcess(
            args=cmd, returncode=0,
            stdout=f"INFO:Slither:{cmd[1]} analyzed (2 contracts)\n",
            stderr="",
        ), payload

    monkeypatch.setattr(slither_multiroot, "which", lambda _n: True)
    monkeypatch.setattr(slither_multiroot, "slither_compile_flags", lambda _r: [])
    monkeypatch.setattr("audit_core.runner.run_slither_json", _run_json)

    row = custom_pattern_matching.run_slither_custom_detector(
        multiroot, "suicidal")

    assert _roots(seen) == ["ProjA", "ProjB"]
    # One finding per root, each anchored to ITS tree. Before anchoring both
    # said `contracts/V.sol`, collided on the dedup key, and one root's finding
    # was dropped as a duplicate of the other's.
    assert sorted(f.file for f in row.findings) == [
        "contracts/ProjA/contracts/V.sol",
        "contracts/ProjB/contracts/V.sol",
    ]


def test_custom_detector_that_compiled_nothing_is_not_a_clean_row(
    multiroot: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """0 findings from 0 compiled contracts is UNKNOWN, not clean. (#2580)"""
    from audit_core.phases.p3_automated_triage import custom_pattern_matching

    def _run_json(cmd, repo, *, output_dir, raw_name, timeout=600):
        return subprocess.CompletedProcess(
            args=cmd, returncode=1, stdout="",
            stderr="INFO:Slither:. analyzed (0 contracts)\n"), ""

    monkeypatch.setattr(slither_multiroot, "which", lambda _n: True)
    monkeypatch.setattr(slither_multiroot, "slither_compile_flags", lambda _r: [])
    monkeypatch.setattr(slither_multiroot, "_solcs_select_args", lambda _s: [])
    monkeypatch.setattr("audit_core.runner.run_slither_json", _run_json)

    row = custom_pattern_matching.run_slither_custom_detector(
        multiroot, "suicidal")

    assert row.status == "error"
    # The real failure reason survives — a dead analyzer's zero findings must
    # not enter the artefact with nothing to explain them (#3311) — and the
    # coverage note says which roots were never looked at.
    assert row.error.strip()
    assert "UNKNOWN rather than clean" in row.coverageLimitation
    assert "contracts/ProjA" in row.coverageLimitation


# ── Phase 4 ────────────────────────────────────────────────────────────────

def test_review_prep_auth_extraction_covers_every_root(
    multiroot: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from audit_core.phases.p4_manual_review import automated_review_prep

    seen: list[Path] = []

    def _run_json(cmd, repo, *, output_dir, raw_name, timeout=600):
        seen.append(Path(repo))
        payload = (
            '{"results": {"printers": [{"additional_fields": {"elements": [{'
            '"name": "sweep", "visibility": "external",'
            ' "modifiers": [{"name": "onlyOwner"}],'
            ' "state_variables_written": [{"name": "bal"}],'
            ' "source_mapping": {"filename_relative": "contracts/V.sol"}}]}}]}}'
        )
        return subprocess.CompletedProcess(
            args=cmd, returncode=0,
            stdout=f"INFO:Slither:{cmd[1]} analyzed (2 contracts)\n",
            stderr="",
        ), payload

    monkeypatch.setattr(slither_multiroot, "which", lambda _n: True)
    monkeypatch.setattr(slither_multiroot, "slither_compile_flags", lambda _r: [])
    monkeypatch.setattr("audit_core.runner.run_slither_json", _run_json)

    entries = automated_review_prep._auth_slither(multiroot, [], None)

    assert _roots(seen) == ["ProjA", "ProjB"]
    assert sorted(e.file for e in entries) == [
        "contracts/ProjA/contracts/V.sol",
        "contracts/ProjB/contracts/V.sol",
    ]


def test_review_prep_upgrade_detectors_cover_every_root(
    multiroot: Path, slither_cwds: list[Path], monkeypatch: pytest.MonkeyPatch,
) -> None:
    from audit_core.phases.p4_manual_review import automated_review_prep

    monkeypatch.setattr(automated_review_prep, "which", lambda _n: True)
    monkeypatch.setattr(
        automated_review_prep, "run",
        lambda *a, **k: subprocess.CompletedProcess(
            args=[], returncode=0, stdout="", stderr=""))

    automated_review_prep._slither_upgrade_check(multiroot, None)

    assert _roots(slither_cwds) == ["ProjA", "ProjB"]


def test_human_summary_keeps_plugin_detectors_out_of_the_run(
    multiroot: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """#3311, on the one printer here that runs the detectors. (#3776)

    `--print human-summary` reports issue counts, so it executes the detector
    loop — including any third-party plugin loaded through entry points. An
    exception in one of them aborts the whole invocation, which #3774 made
    visible the moment these runs started compiling anything: slitherin's
    `public_vs_external` took 53 of 60 per-file units with it.
    """
    from audit_core.phases.p1_fingerprinting import surface_scan

    argvs: list[list[str]] = []

    def _run(cmd, cwd, timeout=600, **kwargs):
        argvs.append(list(cmd))
        return subprocess.CompletedProcess(
            args=cmd, returncode=0,
            stdout="INFO:Slither:. analyzed (1 contracts)\n", stderr="")

    monkeypatch.setattr(slither_multiroot, "which", lambda _n: True)
    monkeypatch.setattr(slither_multiroot, "run", _run)
    monkeypatch.setattr(slither_multiroot, "slither_compile_flags", lambda _r: [])
    monkeypatch.setattr(surface_scan, "which", lambda _n: True)
    monkeypatch.setattr(
        surface_scan, "slither_detector_exclusions",
        lambda: ["--exclude", "pess-public-vs-external"])

    surface_scan._run_slither_summary(multiroot)

    assert argvs
    for argv in argvs:
        assert "--exclude" in argv
        assert argv[argv.index("--exclude") + 1] == "pess-public-vs-external"


def test_per_file_dots_are_collected_and_cleaned_from_beside_the_source(
    multiroot: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """The per-file half of the sweep, which is the half that was invisible."""
    from audit_core.phases.p1_fingerprinting import source_level_arch_viz

    def _run(cmd, cwd, timeout=600, **kwargs):
        if cmd[1] == ".":  # the whole-project unit compiles nothing
            return subprocess.CompletedProcess(
                args=cmd, returncode=1, stdout="",
                stderr="INFO:Slither:. analyzed (0 contracts)\n")
        src = Path(cwd) / cmd[1]
        src.with_name(src.name + ".X.call-graph.dot").write_text("digraph {X}\n")
        return subprocess.CompletedProcess(
            args=cmd, returncode=0,
            stdout=f"INFO:Slither:{cmd[1]} analyzed (2 contracts)\n", stderr="")

    monkeypatch.setattr(slither_multiroot, "which", lambda _n: True)
    monkeypatch.setattr(slither_multiroot, "run", _run)
    monkeypatch.setattr(slither_multiroot, "slither_compile_flags", lambda _r: [])
    monkeypatch.setattr(slither_multiroot, "_solcs_select_args", lambda _s: [])
    monkeypatch.setattr(source_level_arch_viz, "which", lambda _n: True)

    entry = source_level_arch_viz.run_slither_call_graph(
        multiroot, tmp_path.parent / "viz-per-file")

    assert entry is not None
    # Collected, and not left behind where the next run would call them stale.
    assert not list(multiroot.rglob("*.dot"))
