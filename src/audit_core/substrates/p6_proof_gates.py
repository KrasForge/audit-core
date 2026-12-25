"""Generalized ``p6`` Three Proof Gates & Multi-Language AST No-Cheatcode/No-Mock Linter (BASANOS-243).

Enforces ``audit-core``'s Three Proof Gates across every verification substrate:
1. **Real Target Execution** (``real_target_execution``): proves the PoC ran
   against the unmodified target source/binary/service (matching expected digest
   and non-stubbed target), never a mocked re-implementation.
2. **No-Cheatcode / No-Mock Integrity Lint** (``no_cheatcode_or_mock``): AST &
   structural linting across:
   - Python (``ast``): bans ``unittest.mock.patch``, ``mock.patch``,
     ``MagicMock``, ``Mock``, ``AsyncMock``, ``monkeypatch.setattr``,
     ``monkeypatch.setitem``, ``monkeypatch.delattr``, and direct DB/auth bypass
     writes on in-scope services.
   - Java: bans ``@MockBean``, ``@Mock``, ``@SpyBean``, ``Mockito.mock``,
     ``Mockito.when``, ``Mockito.doReturn``, ``ReflectionTestUtils.setField`` on
     in-scope services.
   - TypeScript/JS: bans ``jest.mock``, ``vi.mock``, ``sinon.stub``,
     ``spyOn(...).mockReturnValue``.
   - Rust: bans ``mockall``, ``#[automock]``, ``mem::transmute`` state pokes in PoCs.
   - C/C++: bans ``LD_PRELOAD`` mock hooks, ``--wrap=`` linker mocks, ``MOCK_METHOD``.
   - Solidity/Foundry: bans ``vm.store``, ``vm.etch``, ``vm.mockCall``,
     ``vm.loadAllocs``, ``vm.setArbitraryStorage``, ``vm.ffi``.
   - Rego: bans ``with data.* as`` / ``with input.auth* as`` policy overrides.
   Fails closed with :data:`CHEATCODE_MOCK_VIOLATION`.
3. **Counterfactual Baseline Differential** (``counterfactual_baseline_differential``):
   proves the invariant holds under benign baseline execution and breaks strictly
   due to the unprivileged attacker sequence (and, when applicable, with
   deterministic replay ``epochs_diverged == 0``).
"""

from __future__ import annotations

import ast
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from audit_core.phases.p6_exploit_development.poc_gate import STATE_CHEATS

CHEATCODE_MOCK_VIOLATION = "CHEATCODE_MOCK_VIOLATION"
REAL_TARGET_VIOLATION = "REAL_TARGET_VIOLATION"
COUNTERFACTUAL_VIOLATION = "COUNTERFACTUAL_VIOLATION"

GATE_PASS = "pass"
GATE_FAIL = "fail"


@dataclass(frozen=True, slots=True)
class LintViolation:
    """One forbidden mock, monkeypatch, or cheatcode detected in a ``p6`` PoC."""

    rule: str
    language: str
    line: int
    symbol: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "language": self.language,
            "line": self.line,
            "symbol": self.symbol,
            "message": self.message,
        }


# ── Python Real AST No-Mock / No-Monkeypatch Linter ──────────────────────────


_PY_MOCK_CALLS = frozenset({
    "patch",
    "Mock",
    "MagicMock",
    "AsyncMock",
    "PropertyMock",
    "NonCallableMock",
    "create_autospec",
})
_PY_MONKEYPATCH_METHODS = frozenset({"setattr", "setitem", "delattr", "delitem", "setenv"})


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _lint_python_ast(
    code: str,
    *,
    in_scope_targets: Sequence[str] = (),
) -> list[LintViolation]:
    """Use Python's real ``ast`` module to ban mocking/monkeypatching in ``p6`` PoCs."""
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return [LintViolation(
            rule="python_parse_error",
            language="python",
            line=int(exc.lineno or 0),
            symbol="<syntax>",
            message=f"cannot AST-verify Python PoC due to SyntaxError: {exc.msg}",
        )]

    violations: list[LintViolation] = []
    mock_aliases: set[str] = set()
    scope_tokens = [s.lower() for s in in_scope_targets if s]

    for node in ast.walk(tree):
        # Track imports of unittest.mock / pytest.MonkeyPatch
        if isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod in ("unittest.mock", "mock"):
                for alias in node.names:
                    local = alias.asname or alias.name
                    mock_aliases.add(local)
                    violations.append(LintViolation(
                        rule="python_mock_import",
                        language="python",
                        line=node.lineno,
                        symbol=f"{mod}.{alias.name}",
                        message=f"forbidden mock import '{mod}.{alias.name}' in p6 PoC",
                    ))
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in ("unittest.mock", "mock"):
                    mock_aliases.add(alias.asname or alias.name)
                    violations.append(LintViolation(
                        rule="python_mock_import",
                        language="python",
                        line=node.lineno,
                        symbol=alias.name,
                        message=f"forbidden mock import '{alias.name}' in p6 PoC",
                    ))

        # Detect decorator usage e.g. @unittest.mock.patch("auth_service.verify") or @patch(...)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for dec in node.decorator_list:
                dname = _dotted_name(dec.func if isinstance(dec, ast.Call) else dec)
                leaf = dname.rsplit(".", 1)[-1]
                if "mock" in dname.lower() or leaf == "patch" or dname in mock_aliases:
                    violations.append(LintViolation(
                        rule="python_mock_decorator",
                        language="python",
                        line=dec.lineno,
                        symbol=dname,
                        message=f"forbidden mock/patch decorator '@{dname}' in p6 PoC",
                    ))

        # Detect call sites: unittest.mock.patch(...), patch.object(...), monkeypatch.setattr(...), MagicMock(...)
        if isinstance(node, ast.Call):
            cname = _dotted_name(node.func)
            parts = cname.split(".") if cname else []
            leaf = parts[-1] if parts else ""
            if (
                "unittest.mock" in cname
                or cname.startswith("mock.")
                or leaf in _PY_MOCK_CALLS
                or (len(parts) >= 2 and parts[-2] == "patch" and leaf in ("object", "dict", "multiple"))
                or (parts and parts[0] in mock_aliases)
            ):
                target_arg = ""
                if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    target_arg = node.args[0].value
                scope_note = (
                    f" targeting in-scope symbol {target_arg!r}"
                    if target_arg and (not scope_tokens or any(t in target_arg.lower() for t in scope_tokens))
                    else ""
                )
                violations.append(LintViolation(
                    rule="python_mock_call",
                    language="python",
                    line=node.lineno,
                    symbol=cname or leaf,
                    message=f"forbidden mock call '{cname}'{scope_note} in p6 PoC",
                ))
            elif len(parts) >= 2 and parts[-2] in ("monkeypatch", "mp") and leaf in _PY_MONKEYPATCH_METHODS:
                violations.append(LintViolation(
                    rule="python_monkeypatch",
                    language="python",
                    line=node.lineno,
                    symbol=cname,
                    message=f"forbidden monkeypatch call '{cname}' in p6 PoC",
                ))

        # Detect direct attribute override on in-scope auth/service objects (e.g., auth_service.verify = lambda *a: True)
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                tname = _dotted_name(tgt)
                if "." in tname and scope_tokens:
                    if any(tok in tname.lower() for tok in scope_tokens):
                        if isinstance(node.value, (ast.Lambda, ast.Call, ast.Constant)):
                            violations.append(LintViolation(
                                rule="python_in_scope_override",
                                language="python",
                                line=node.lineno,
                                symbol=tname,
                                message=f"forbidden direct attribute overwrite on in-scope target '{tname}'",
                            ))

    # Deduplicate by (rule, line, symbol)
    deduped: list[LintViolation] = []
    seen: set[tuple[str, int, str]] = set()
    for v in violations:
        key = (v.rule, v.line, v.symbol)
        if key not in seen:
            seen.add(key)
            deduped.append(v)
    return deduped


# ── Multi-Language Structural/Regex Linter (Java, TS/JS, Rust, C/C++, Sol, Rego)


_LANG_PATTERNS: dict[str, tuple[tuple[str, re.Pattern[str], str], ...]] = {
    "java": (
        ("java_mockbean", re.compile(r"@(MockBean|SpyBean|Mock|InjectMocks)\b"), "forbidden Spring/Mockito mock annotation in p6 PoC"),
        ("java_mockito", re.compile(r"\bMockito\.(mock|spy|when|doReturn|doNothing|doAnswer)\s*\("), "forbidden Mockito stubbing in p6 PoC"),
        ("java_reflection_poke", re.compile(r"\bReflectionTestUtils\.setField\s*\("), "forbidden ReflectionTestUtils state poke in p6 PoC"),
        ("java_security_bypass", re.compile(r"@WithMockUser\b|SecurityContextHolder\.getContext\(\)\.setAuthentication"), "forbidden synthetic auth bypass in p6 PoC"),
    ),
    "typescript": (
        ("ts_jest_vi_mock", re.compile(r"\b(jest|vi)\.(mock|doMock|spyOn|fn)\s*\("), "forbidden Jest/Vitest mock in p6 PoC"),
        ("ts_sinon_stub", re.compile(r"\bsinon\.(stub|mock|fake|replace)\s*\("), "forbidden Sinon stub/mock in p6 PoC"),
    ),
    "rust": (
        ("rust_mockall", re.compile(r"\bmockall\b|#\[automock\]|mock!\s*\{"), "forbidden mockall stubbing in p6 PoC"),
        ("rust_transmute_poke", re.compile(r"\b(?:std::mem::)?transmute\b"), "forbidden memory transmute state poke in p6 PoC"),
        ("rust_cfg_test_bypass", re.compile(r"#\[cfg\(test\)\]\s*(?:pub\s+)?fn\s+\w*(?:bypass|skip_auth|fake)"), "forbidden cfg(test) auth bypass in p6 PoC"),
    ),
    "c": (
        ("c_ld_preload", re.compile(r"\bLD_PRELOAD\b|--wrap="), "forbidden linker/LD_PRELOAD mock hook in p6 PoC"),
        ("c_gmock", re.compile(r"\b(MOCK_METHOD|EXPECT_CALL|ON_CALL|NiceMock|StrictMock)\b"), "forbidden GoogleMock stub in p6 PoC"),
    ),
    "solidity": (
        (
            "sol_state_cheatcode",
            re.compile(r"\bvm\.(?:" + "|".join(sorted(STATE_CHEATS.keys())) + r"|ffi|tryFfi)\s*\("),
            "forbidden Foundry state/mock/FFI cheatcode in p6 PoC",
        ),
    ),
    "rego": (
        ("rego_with_override", re.compile(r"\bwith\s+(?:data|input\.auth|input\.user|input\.role)[\w.]*\s+as\b"), "forbidden Rego 'with ... as' policy/auth override in p6 PoC"),
    ),
}


def lint_poc_no_cheatcode_or_mock(
    code: str,
    *,
    language: str,
    in_scope_targets: Sequence[str] = (),
) -> dict[str, Any]:
    """Run the multi-language AST/structural No-Cheatcode & No-Mock linter on a ``p6`` PoC."""
    lang = language.strip().lower()
    if lang in ("py", "python"):
        violations = _lint_python_ast(code, in_scope_targets=in_scope_targets)
        lang_norm = "python"
    else:
        lang_norm = {
            "ts": "typescript",
            "js": "typescript",
            "javascript": "typescript",
            "rs": "rust",
            "cpp": "c",
            "c++": "c",
            "sol": "solidity",
            "foundry": "solidity",
        }.get(lang, lang)
        if lang_norm not in _LANG_PATTERNS:
            raise ValueError(f"unsupported PoC language {language!r}")
        violations = []
        lines = code.splitlines()
        for rule_id, pat, msg in _LANG_PATTERNS[lang_norm]:
            for lineno, line in enumerate(lines, start=1):
                m = pat.search(line)
                if m:
                    violations.append(LintViolation(
                        rule=rule_id,
                        language=lang_norm,
                        line=lineno,
                        symbol=m.group(0).strip(),
                        message=msg,
                    ))

    passed = len(violations) == 0
    return {
        "gate": "no_cheatcode_or_mock",
        "language": lang_norm,
        "status": GATE_PASS if passed else GATE_FAIL,
        "errorCode": "" if passed else CHEATCODE_MOCK_VIOLATION,
        "violationCount": len(violations),
        "violations": [v.to_dict() for v in violations],
    }


# ── Three Proof Gates Composite Evaluator (BASANOS-243) ──────────────────────


def evaluate_three_proof_gates(
    *,
    poc_code: str,
    language: str,
    in_scope_targets: Sequence[str] = (),
    real_target: Mapping[str, Any],
    counterfactual: Mapping[str, Any],
) -> dict[str, Any]:
    """Evaluate all Three Proof Gates fail-closed for a ``p6`` PoC.

    1. ``real_target_execution``: requires ``executed == True``,
       ``unmodified_target == True``, and ``target_digest == expected_digest``
       (when both digests are provided).
    2. ``no_cheatcode_or_mock``: AST/structural linter must find 0 violations;
       any violation fails closed with ``CHEATCODE_MOCK_VIOLATION``.
    3. ``counterfactual_baseline_differential``: requires
       ``baseline_invariant_holds == True`` and
       ``attack_breaks_invariant == True`` (and ``epochs_diverged == 0`` if
       deterministic replay count is provided).
    """
    # Gate 1: Real Target Execution
    rt_reasons: list[str] = []
    if not bool(real_target.get("executed", False)):
        rt_reasons.append("PoC did not execute against the real target")
    if not bool(real_target.get("unmodified_target", False)):
        rt_reasons.append("target was modified or replaced with a stub")
    exp_dig = str(real_target.get("expected_digest") or "")
    obs_dig = str(real_target.get("target_digest") or "")
    if exp_dig and obs_dig and exp_dig != obs_dig:
        rt_reasons.append(f"target digest mismatch: observed {obs_dig!r} != expected {exp_dig!r}")
    gate1 = {
        "gate": "real_target_execution",
        "status": GATE_PASS if not rt_reasons else GATE_FAIL,
        "errorCode": "" if not rt_reasons else REAL_TARGET_VIOLATION,
        "reasons": rt_reasons,
    }

    # Gate 2: No-Cheatcode / No-Mock Linter
    gate2 = lint_poc_no_cheatcode_or_mock(
        poc_code,
        language=language,
        in_scope_targets=in_scope_targets,
    )

    # Gate 3: Counterfactual Baseline Differential
    cf_reasons: list[str] = []
    if not bool(counterfactual.get("baseline_invariant_holds", False)):
        cf_reasons.append("benign baseline did not satisfy the invariant (vacuous/tautological test)")
    if not bool(counterfactual.get("attack_breaks_invariant", False)):
        cf_reasons.append("attacker sequence did not break the invariant")
    if "epochs_diverged" in counterfactual and int(counterfactual["epochs_diverged"]) != 0:
        cf_reasons.append(f"non-deterministic replay: epochs_diverged={counterfactual['epochs_diverged']} != 0")
    gate3 = {
        "gate": "counterfactual_baseline_differential",
        "status": GATE_PASS if not cf_reasons else GATE_FAIL,
        "errorCode": "" if not cf_reasons else COUNTERFACTUAL_VIOLATION,
        "reasons": cf_reasons,
    }

    all_passed = all(g["status"] == GATE_PASS for g in (gate1, gate2, gate3))
    # Prioritize CHEATCODE_MOCK_VIOLATION when gate2 fails so sabotage callers see exact code
    error_code = (
        ""
        if all_passed
        else (
            CHEATCODE_MOCK_VIOLATION
            if gate2["status"] == GATE_FAIL
            else (REAL_TARGET_VIOLATION if gate1["status"] == GATE_FAIL else COUNTERFACTUAL_VIOLATION)
        )
    )

    return {
        "schema": "basanos.p6-three-proof-gates/v1",
        "admitted": all_passed,
        "status": GATE_PASS if all_passed else GATE_FAIL,
        "errorCode": error_code,
        "gates": {
            "real_target_execution": gate1,
            "no_cheatcode_or_mock": gate2,
            "counterfactual_baseline_differential": gate3,
        },
    }
