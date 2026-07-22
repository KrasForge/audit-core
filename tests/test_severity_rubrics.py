"""Platform severity rubrics as versionable data (#2074)."""

from __future__ import annotations

from audit_core.severity_rubrics import (
    as_grid,
    platforms,
    rubric_for,
    severity,
    version,
)


class TestData:
    def test_version_present(self):
        assert version()

    def test_platforms_include_the_four_plus_default(self):
        p = platforms()
        assert {"default", "code4rena", "sherlock", "immunefi", "cantina"} <= set(p)

    def test_rubric_falls_back_to_default(self):
        assert rubric_for("nonexistent-platform") == rubric_for("default")

    def test_every_matrix_is_complete_3x3(self):
        for p in platforms():
            matrix = rubric_for(p)["matrix"]
            assert len(matrix) == 9


class TestSeverityLookup:
    def test_default_matrix(self):
        assert severity("high", "high") == "Critical"
        assert severity("low", "low") == "Low"
        assert severity("high", "low") == "Medium"

    def test_per_platform_differs(self):
        # Code4rena has no Critical tier; a high/high maps to High.
        assert severity("high", "high", platform="code4rena") == "High"
        assert severity("high", "high", platform="immunefi") == "Critical"

    def test_synonyms_normalized(self):
        assert severity("critical", "high") == severity("high", "high")
        assert severity("high", "informational") == severity("high", "low")

    def test_unknown_level_defaults_to_medium_axis(self):
        # A garbage impact is treated as medium.
        assert severity("bogus", "medium") == severity("medium", "medium")

    def test_case_insensitive_platform(self):
        assert severity("high", "high", platform="Code4Rena") == "High"


class TestGrid:
    def test_grid_is_nine_rows(self):
        grid = as_grid("sherlock")
        assert len(grid) == 9
        assert all({"impact", "likelihood", "severity"} == set(r) for r in grid)
