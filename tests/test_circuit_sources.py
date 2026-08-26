"""Circuit sources are reachable, and the Solidity corpus did not move. (#3703)

Before this, `iter_source_paths` globbed `*.sol` and filtered `suffix ==
".sol"`, so a `.circom` file was unreachable from the pipeline however a
detector asked for it, and `skeleton` passed one through unchanged — an auditor
reading the skeleton to decide what to review saw no circuit at all.

The circuit enumerator is a *sibling* of the Solidity one rather than a
widening of it, because every p3 detector draws its corpus from that function
and every one is written against Solidity. These tests hold both halves of
that: circuits are reachable, and the Solidity corpus is byte-identical to what
it was.
"""

from __future__ import annotations

from audit_core.phases.p1_fingerprinting.fork_delta import (
    gather_circuit_sources,
    gather_sources,
    iter_circuit_paths,
    iter_source_paths,
)
from audit_core.phases.p1_fingerprinting.skeleton import _LANGS, skeletonize

_CIRCUIT = """pragma circom 2.0.0;
include "circomlib/circuits/comparators.circom";

// Multiplies two field elements.
template Multiplier(n) {
    signal input a;
    signal input b;
    signal output c;
    var acc = 0;
    for (var i = 0; i < n; i++) {
        acc += i;
    }
    c <== a * b;
}

component main {public [a]} = Multiplier(4);
"""


def _mixed_repo(root):
    """A repo shipping protocol Solidity, a protocol circuit, and vendored noise."""
    (root / "src").mkdir()
    (root / "src" / "Vault.sol").write_text("contract Vault { function f() public {} }")
    (root / "circuits").mkdir()
    (root / "circuits" / "main.circom").write_text(_CIRCUIT)
    vendored = root / "node_modules" / "circomlib"
    vendored.mkdir(parents=True)
    (vendored / "poseidon.circom").write_text("template Poseidon() { signal input x; }")
    (root / "test").mkdir()
    (root / "test" / "fixture.circom").write_text("template F() { signal input y; }")
    return root


class TestCircuitEnumeration:
    def test_only_the_targets_own_circuits_are_returned(self, tmp_path):
        # A bundled circomlib circuit is not the audited artifact — the lesson
        # of #2938 / #2940, whose filter this reuses rather than restating.
        repo = _mixed_repo(tmp_path)
        assert [str(p) for p in iter_circuit_paths(repo)] == ["circuits/main.circom"]

    def test_gather_reads_the_text_of_those_same_files(self, tmp_path):
        repo = _mixed_repo(tmp_path)
        got = gather_circuit_sources(repo)
        assert [rel for rel, _ in got] == ["circuits/main.circom"]
        assert got[0][1] == _CIRCUIT

    def test_a_repo_with_no_circuits_is_empty_not_an_error(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "V.sol").write_text("contract V {}")
        assert iter_circuit_paths(tmp_path) == []
        assert gather_circuit_sources(tmp_path) == []


class TestTheSolidityCorpusDidNotMove:
    """The regression lock: adding a circuit must not change what Solidity
    detectors see. Widening `iter_source_paths` instead of adding a sibling
    would hand `.circom` text to seventy-odd detectors written for Solidity."""

    def test_adding_circuits_leaves_gather_sources_byte_identical(self, tmp_path):
        sol_only = tmp_path / "sol_only"
        (sol_only / "src").mkdir(parents=True)
        (sol_only / "src" / "Vault.sol").write_text(
            "contract Vault { function f() public {} }")

        before = gather_sources(sol_only)

        # The same tree, plus circuits.
        (sol_only / "circuits").mkdir()
        (sol_only / "circuits" / "main.circom").write_text(_CIRCUIT)

        assert gather_sources(sol_only) == before, (
            "adding a .circom changed the Solidity corpus a detector sees")

    def test_neither_enumerator_returns_the_others_files(self, tmp_path):
        repo = _mixed_repo(tmp_path)
        assert all(p.suffix == ".sol" for p in iter_source_paths(repo))
        assert all(p.suffix == ".circom" for p in iter_circuit_paths(repo))

    def test_a_circuit_never_reaches_a_solidity_detector(self, tmp_path):
        repo = _mixed_repo(tmp_path)
        assert not [rel for rel, _ in gather_sources(repo) if rel.endswith(".circom")]


class TestCircomSkeleton:
    def test_circom_is_a_known_skeleton_language(self):
        assert ".circom" in _LANGS

    def test_a_template_body_is_elided(self, tmp_path):
        out = skeletonize(_CIRCUIT, ".circom")
        assert out != _CIRCUIT
        assert "more lines */" in out
        # The loop body is what the elision is for.
        assert "acc += i;" not in out
        assert len(out) < len(_CIRCUIT)

    def test_the_signal_interface_survives_the_elision(self):
        # Circom declares the interface INSIDE the body, where Solidity's state
        # variables sit outside every function and survive for free. Eliding
        # whole would leave `template Multiplier(n) { /* 9 lines */ }` — the one
        # shape from which a reviewer cannot tell what the circuit proves.
        out = skeletonize(_CIRCUIT, ".circom")
        assert "signal input a;" in out
        assert "signal input b;" in out
        assert "signal output c;" in out

    def test_the_entry_point_and_doc_comment_survive(self):
        out = skeletonize(_CIRCUIT, ".circom")
        assert "component main {public [a]} = Multiplier(4);" in out
        assert "// Multiplies two field elements." in out
        assert "template Multiplier(n)" in out

    def test_a_signal_in_a_comment_is_not_resurrected(self):
        src = (
            "template T() {\n"
            "    signal input real;\n"
            "    // signal input commented;\n"
            '    var s = "signal input quoted";\n'
            "    real === 1;\n"
            "}\n"
        )
        out = skeletonize(src, ".circom")
        assert "signal input real;" in out
        assert "commented" not in out
        assert "quoted" not in out

    def test_a_function_body_with_no_signals_elides_whole(self):
        src = "function helper(x) {\n    var y = x + 1;\n    return y;\n}\n"
        out = skeletonize(src, ".circom")
        assert "lines */ }" in out
        assert "var y" not in out


class TestSkeletonSummaryCountsCircomBodies:
    """The `functions` tally counts the rendered elision marker, and the
    keep-form renders a different one. Counting only the whole-body shape
    reported every signal-bearing template as `functions: 0` — elided in the
    text but absent from the summary the p1 artifact reports."""

    def test_elided_templates_are_counted(self, tmp_path):
        from audit_core.phases.p1_fingerprinting.skeleton import run_skeleton

        (tmp_path / "circuits").mkdir()
        (tmp_path / "circuits" / "main.circom").write_text(
            "template M(n) {\n"
            "  signal input a;\n"
            "  signal output c;\n"
            "  var z = 0;\n"
            "  c <== a;\n"
            "}\n"
            "\n"
            "function h(x) {\n"
            "  var y = 1;\n"
            "  return y;\n"
            "}\n"
        )
        row = next(f for f in run_skeleton(tmp_path)["files"]
                   if f["path"].endswith(".circom"))
        # One keep-form template + one whole-body function.
        assert row["functions"] == 2
        assert row["contracts"] == ["M", "h"]

    def test_the_run_covers_circuits_at_all(self, tmp_path):
        # p1 orientation was blind to circuits: an auditor reading skeleton.md
        # to decide what to review saw no circuit in the target.
        from audit_core.phases.p1_fingerprinting.skeleton import run_skeleton

        (tmp_path / "circuits").mkdir()
        (tmp_path / "circuits" / "main.circom").write_text(_CIRCUIT)
        paths = [f["path"] for f in run_skeleton(tmp_path)["files"]]
        assert "circuits/main.circom" in paths


class TestOtherLanguagesAreUnaffected:
    """`keep` defaults to None everywhere else, so elision is byte-identical."""

    def test_only_circom_sets_keep(self):
        assert [s for s, lang in _LANGS.items() if lang.keep is not None] == [".circom"]

    def test_solidity_still_elides_whole_bodies(self):
        src = (
            "contract C {\n"
            "    uint256 public total;\n"
            "    function f() public {\n"
            "        total = 1;\n"
            "        emit E();\n"
            "    }\n"
            "}\n"
        )
        out = skeletonize(src, ".sol")
        # State variables live outside the body and survive, as always.
        assert "uint256 public total;" in out
        assert "total = 1;" not in out
        assert "/* 2 lines */" in out
