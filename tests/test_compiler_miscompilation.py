"""Golden fixtures for the SOL-ID compiler-miscompilation matrix (#1591).

A finding fires only when BOTH the triggering source pattern is present AND the
resolved compiler version intersects the advisory's forbidden range. Each pair
below asserts the pattern on a forbidden version fires and the SAME pattern on a
safe version stays quiet.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.pragma_scan import (
    _ADVISORIES,
    _COMPILED,
    _intersects,
    _resolve_range,
    find_miscompilation_issues,
    scan_findings,
)


def _ids(src: str) -> set[str]:
    return {i.sol_id for i in find_miscompilation_issues([("C.sol", src)])}


# -- version-range resolution ------------------------------------------------

def test_resolve_exact():
    assert _resolve_range("0.8.19") == ((0, 8, 19), (0, 8, 20))


def test_resolve_caret():
    assert _resolve_range("^0.8.19") == ((0, 8, 19), (0, 9, 0))


def test_resolve_bounded():
    assert _resolve_range(">=0.8.0 <0.9.0") == ((0, 8, 0), (0, 9, 0))


def test_resolve_unbounded_ge():
    assert _resolve_range(">=0.8.0") == ((0, 8, 0), (10**6, 0, 0))


def test_resolve_or_union_skipped():
    assert _resolve_range(">=0.7.0 <0.8.0 || >=0.8.4") is None


def test_intersects_half_open():
    # forbidden [0.8.5, 0.8.23)
    assert _intersects(((0, 8, 19), (0, 9, 0)), (0, 8, 5), (0, 8, 23))
    # exactly at the exclusive upper bound -> no overlap
    assert not _intersects(((0, 8, 23), (0, 8, 24)), (0, 8, 5), (0, 8, 23))


# -- per-advisory golden pairs (pattern x version) ---------------------------

def _verbatim(ver: str) -> str:
    return (f"pragma solidity {ver};\ncontract C {{\n"
            "  function f() external {\n"
            "    assembly { let x := verbatim_1i_1o(hex\"6000\", 1) }\n"
            "  }\n}\n")


def test_sol_2023_3_fires_on_forbidden():
    assert "SOL-2023-3" in _ids(_verbatim("0.8.10"))


def test_sol_2023_3_quiet_on_safe():
    assert "SOL-2023-3" not in _ids(_verbatim("0.8.25"))


def _selector(ver: str) -> str:
    # SOL-2023-1 drops the side effects of the expression the `.selector` is
    # READ FROM: `mutate().g.selector` never runs `mutate()`. The old fixture
    # put the call on the other side of the read (`reg(this.f.selector,
    # mutate())`), encoding a trigger that matched any call-shaped token in the
    # statement — and so fired on canonical SafeERC20's `address(this)` (#2673).
    return (f"pragma solidity {ver};\ncontract C {{\n"
            "  function f() external {\n"
            "    reg(mutate().g.selector);\n"
            "  }\n  function mutate() internal returns (C) {}\n"
            "  function reg(bytes4 s) internal {}\n}\n")


def test_sol_2023_1_fires_on_forbidden():
    assert "SOL-2023-1" in _ids(_selector("0.8.10"))


def test_sol_2023_1_quiet_on_safe():
    assert "SOL-2023-1" not in _ids(_selector("0.8.25"))


def _asm_return(ver: str) -> str:
    return (f"pragma solidity {ver};\ncontract C {{\n  uint x;\n"
            "  function f() external {\n    x = 1;\n"
            "    assembly { return(0, 0x20) }\n  }\n}\n")


def test_sol_2022_7_fires_on_forbidden():
    assert "SOL-2022-7" in _ids(_asm_return("0.8.15"))


def test_sol_2022_7_quiet_on_safe():
    assert "SOL-2022-7" not in _ids(_asm_return("0.8.20"))


def _bytes_push(ver: str) -> str:
    return (f"pragma solidity {ver};\ncontract C {{\n  bytes b;\n"
            "  function f() external { b.push(0x01); }\n}\n")


def test_sol_2022_5_fires_on_forbidden():
    assert "SOL-2022-5" in _ids(_bytes_push("0.7.0"))


def test_sol_2022_5_quiet_on_safe():
    assert "SOL-2022-5" not in _ids(_bytes_push("0.8.20"))


# -- compiler floors (version-only, blanket) ---------------------------------

def test_floor_fires_on_pre_080():
    assert "FLOOR-0.8.0" in _ids("pragma solidity 0.7.6;\ncontract C {}\n")


def test_floor_quiet_on_080_plus():
    assert "FLOOR-0.8.0" not in _ids("pragma solidity 0.8.1;\ncontract C {}\n")


# -- both predicates are required --------------------------------------------

def test_pattern_without_forbidden_version_quiet():
    # verbatim, but on a safe compiler -> no miscompilation finding at all.
    assert _ids(_verbatim("0.8.25")) == set()


def test_forbidden_version_without_pattern_quiet():
    # forbidden-range compiler but no triggering pattern -> quiet (0.8.10 is
    # above every floor, so nothing fires).
    assert _ids("pragma solidity 0.8.10;\ncontract C {}\n") == set()


# -- matrix integrity --------------------------------------------------------

def test_all_advisories_well_formed():
    seen = set()
    for adv, compiled in _COMPILED:
        assert adv.lo < adv.hi, f"{adv.sol_id} has an empty forbidden range"
        assert adv.severity in {"low", "medium", "high"}
        assert len(compiled) == len(adv.patterns)  # every pattern compiled
        assert adv.sol_id not in seen, f"duplicate SOL-ID {adv.sol_id}"
        seen.add(adv.sol_id)
    assert len(_ADVISORIES) >= 10  # all 10 taxonomy rows represented


def test_findings_surface_in_scan_findings():
    findings = scan_findings([("C.sol", _verbatim("0.8.10"))])
    dets = {f.detector for f in findings}
    assert "compiler-miscompilation:SOL-2023-3" in dets
    hit = next(f for f in findings if f.detector.endswith("SOL-2023-3"))
    assert hit.confidence == "high"
    assert "SOL-2023-3" in hit.description
