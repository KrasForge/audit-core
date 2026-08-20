"""Every p5 producer writes where ``forge test`` actually collects. (#3313)

Six producers hardcoded ``test/audit-core/``, which is wrong whenever
foundry.toml points ``test`` elsewhere — and wrong in a way that hides. The
harness still *compiles* (``forge build`` reaches every source), so a build
check passes while ``forge test --match-path`` matches nothing and the campaign
runs zero tests. The symptom was already known and guarded (#2261 records
"forge executed no tests (nothing matched the invariant suite path)" rather than
a false pass); this pins the cause.
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.runner import (
    audit_core_test_dir,
    audit_core_test_rel,
    foundry_test_dir,
)

SRC = Path(__file__).resolve().parent.parent / "src" / "audit_core"
P5 = SRC / "phases" / "p5_dynamic_analysis"

#: The producers that write generated Solidity into the target's test tree.
PRODUCERS = (
    "invariant_harness.py",
    "invariant_suite.py",
    "metamorphic.py",
    "halmos_harness.py",
    "differential_harness.py",
    "sim_harness.py",
)


def _foundry(tmp_path: Path, test_key: str | None) -> Path:
    body = "[profile.default]\nsrc = \"contracts\"\n"
    if test_key is not None:
        body += f'test = "{test_key}"\n'
    (tmp_path / "foundry.toml").write_text(body)
    return tmp_path


class TestResolution:
    def test_explicit_test_key_is_honoured(self, tmp_path):
        repo = _foundry(tmp_path, "test-foundry")
        assert foundry_test_dir(repo) == repo / "test-foundry"
        assert audit_core_test_dir(repo) == repo / "test-foundry" / "audit-core"

    def test_default_is_test_when_the_key_is_absent(self, tmp_path):
        repo = _foundry(tmp_path, None)
        assert foundry_test_dir(repo) == repo / "test"

    def test_default_is_test_without_a_foundry_toml(self, tmp_path):
        assert foundry_test_dir(tmp_path) == tmp_path / "test"

    def test_unparseable_toml_degrades_to_test(self, tmp_path):
        (tmp_path / "foundry.toml").write_text("this is not toml {{{")
        assert foundry_test_dir(tmp_path) == tmp_path / "test"

    def test_active_profile_wins_over_default(self, tmp_path, monkeypatch):
        (tmp_path / "foundry.toml").write_text(
            '[profile.default]\ntest = "test"\n[profile.ci]\ntest = "ci-tests"\n')
        monkeypatch.setenv("FOUNDRY_PROFILE", "ci")
        assert foundry_test_dir(tmp_path) == tmp_path / "ci-tests"

    def test_unknown_profile_falls_back_to_default(self, tmp_path, monkeypatch):
        (tmp_path / "foundry.toml").write_text(
            '[profile.default]\ntest = "test-foundry"\n')
        monkeypatch.setenv("FOUNDRY_PROFILE", "nope")
        assert foundry_test_dir(tmp_path) == tmp_path / "test-foundry"


class TestRelativePaths:
    """The recorded path and the written path must agree: the manifest value is
    what gets passed to ``forge test --match-path``."""

    def test_rel_matches_the_write_location(self, tmp_path):
        repo = _foundry(tmp_path, "test-foundry")
        assert audit_core_test_rel(repo, "Invariants.t.sol") == (
            "test-foundry/audit-core/Invariants.t.sol")
        assert (repo / audit_core_test_rel(repo, "Invariants.t.sol")).parent == \
            audit_core_test_dir(repo)

    def test_glob_is_under_the_same_root(self, tmp_path):
        repo = _foundry(tmp_path, "test-foundry")
        assert audit_core_test_rel(repo, "*") == "test-foundry/audit-core/*"

    def test_nested_parts_are_joined(self, tmp_path):
        repo = _foundry(tmp_path, "t")
        assert audit_core_test_rel(repo, "mocks", "Weird.sol") == (
            "t/audit-core/mocks/Weird.sol")

    def test_bare_root_has_no_trailing_slash(self, tmp_path):
        repo = _foundry(tmp_path, "test-foundry")
        assert audit_core_test_rel(repo) == "test-foundry/audit-core"


class TestNoProducerHardcodesTheTestDir:
    """The drift guard. A new producer that hardcodes `test/audit-core` writes
    somewhere `forge test` may never look, and nothing else would catch it."""

    #: `repo / "test" / "audit-core"` or the literal path, in code (not prose).
    HARDCODED = re.compile(
        r'''/\s*["']test["']\s*/\s*["']audit-core["']'''
        r'''|["']test/audit-core''')

    def test_no_producer_builds_the_path_by_hand(self):
        offenders = []
        for name in PRODUCERS:
            path = P5 / name
            for i, line in enumerate(path.read_text().splitlines(), 1):
                code = line.split("#", 1)[0]
                if self.HARDCODED.search(code):
                    offenders.append(f"{name}:{i}: {line.strip()[:70]}")
        assert not offenders, (
            "these build the harness path by hand instead of using "
            "runner.audit_core_test_dir / audit_core_test_rel:\n  "
            + "\n  ".join(offenders)
        )

    def test_every_producer_uses_the_shared_helper(self):
        missing = [
            name for name in PRODUCERS
            if "audit_core_test_dir" not in (P5 / name).read_text()
            and "audit_core_test_rel" not in (P5 / name).read_text()
        ]
        assert not missing, f"producers not wired to the helper: {missing}"


class TestSourceRootsAreWhatTheProjectBuilds3737:
    """Which directories `forge build` compiles, for a generator that has to
    import a contract by relative path. (#3737)

    A file outside these roots is not in the compilation, so its own imports
    resolve under no remapping context and importing that copy fails on the
    dependency. An explorer-staged target carries the same contract twice —
    pristine dump and buildable harness — and only the second one works.
    """

    def test_the_configured_src_and_libs_are_returned(self, tmp_path):
        from audit_core.runner import foundry_source_roots

        (tmp_path / "foundry.toml").write_text(
            '[profile.default]\nsrc = "harness"\nlibs = ["lib", "vendor"]\n')
        for name in ("harness", "lib", "vendor", "contracts"):
            (tmp_path / name).mkdir()
        assert foundry_source_roots(tmp_path) == (
            tmp_path / "harness", tmp_path / "lib", tmp_path / "vendor")

    def test_a_root_that_does_not_exist_is_dropped(self, tmp_path):
        """An absent root must not read as "nothing is in the build"."""
        from audit_core.runner import foundry_source_roots

        (tmp_path / "foundry.toml").write_text(
            '[profile.default]\nsrc = "harness"\n')
        assert foundry_source_roots(tmp_path) == ()

    def test_no_foundry_toml_expresses_no_preference(self, tmp_path):
        from audit_core.runner import foundry_source_roots

        (tmp_path / "src").mkdir()
        assert foundry_source_roots(tmp_path) == ()

    def test_active_profile_wins_over_default(self, tmp_path, monkeypatch):
        from audit_core.runner import foundry_source_roots

        (tmp_path / "foundry.toml").write_text(
            '[profile.default]\nsrc = "a"\n[profile.ci]\nsrc = "b"\n')
        (tmp_path / "a").mkdir()
        (tmp_path / "b").mkdir()
        monkeypatch.setenv("FOUNDRY_PROFILE", "ci")
        assert foundry_source_roots(tmp_path)[0] == tmp_path / "b"
