"""Math libraries against exact arithmetic, with nothing left to author.

``reference_differential`` checks functions a deployed contract exposes and asks the
agent to write the reference. A math library has neither: its functions are
``internal``, and what ``sqrt`` or ``mulDiv`` should return is not a matter of the
target's specification. So for a function whose name says what it computes, this
module generates a contract that calls the library, runs one fixed set of inputs, and
compares every result with Python's integers, fractions and decimals.

Two shapes are recognised:

* **integers**: ``sqrt``, ``mulDiv``, ``log2`` and the like. A result one unit away
  from the exact one is rounding and is not reported.
* **decimal floats**: a user defined type with an encoder ``(int, int) -> T`` and a
  decoder ``T -> (int, int)``. The inputs are the decoded ones, so an encoding error
  is not blamed on the operation. How many digits a format holds is read from what
  its own encoder returns.

What counts as wrong: a value away from the exact one, an answer where there is none
(the logarithm of a negative number), and a call that ends without returning anything.
The last is what ``stop()`` in an ``internal`` function does: it ends the caller's
whole transaction, and reports success. A revert is only counted, because refusing an
input can be the design.
"""

from __future__ import annotations

import random
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from decimal import Context, Decimal
from fractions import Fraction
from math import isqrt

from audit_core.models import MathLibraryCheck
from audit_core.phases.p3_automated_triage.taint import Function, parse_functions

#: One file per suite, so that libraries with different pragmas stay apart.
SUITE_PREFIX = "MathReference"
SUITE_CONTRACT = "MathReferenceTest"
_CALLS_CONTRACT = "MathReferenceCalls"
_TAG = "MATHREF"
_LINE_RE = re.compile(rf"\b{_TAG}\|(\w+)\|(\d+)\|(ok|empty|revert)\|0x([0-9a-f]*)")

#: Digits a float may lose at the end of its shortest format before it is wrong.
_SPARE_DIGITS = 4
_WORD = 1 << 256
_PRECISE = Context(prec=160, Emax=10**9, Emin=-(10**9))


class NoValue(Exception):
    """The function has no value for this input, so it must not return one."""


# ── what the names mean ─────────────────────────────────────────────────────


def _up(a: int, b: int) -> int:
    return -(-a // b)


def _divides(fn: Callable[..., int]) -> Callable[..., int]:
    def checked(*args: int) -> int:
        if args[-1] == 0:
            raise NoValue
        return fn(*args)
    return checked


def _log(base: int) -> Callable[[int], int]:
    def log(x: int) -> int:
        if x <= 0:
            raise NoValue
        n = 0
        while x >= base:
            x //= base
            n += 1
        return n
    return log


#: normalised name -> (how many arguments, exact result). Rounding is not in a name,
#: so one unit either way is allowed when results are compared.
_INTEGER: dict[str, tuple[int, Callable[..., int]]] = {
    **dict.fromkeys(("sqrt", "isqrt", "sqrtdown", "sqrtup", "floorsqrt"), (1, isqrt)),
    **dict.fromkeys(("muldiv", "muldivdown", "fullmuldiv", "mulmuldiv"),
                    (3, _divides(lambda a, b, c: a * b // c))),
    **dict.fromkeys(("muldivup", "muldivroundingup", "fullmuldivup"),
                    (3, _divides(lambda a, b, c: _up(a * b, c)))),
    **dict.fromkeys(("divup", "ceildiv", "divroundingup"), (2, _divides(_up))),
    **dict.fromkeys(("mulwad", "wmul", "mulwaddown", "wadmul", "wmuldown", "mulwadup", "wmulup"),
                    (2, lambda a, b: a * b // 10**18)),
    **dict.fromkeys(("divwad", "wdiv", "divwaddown", "waddiv", "wdivdown", "divwadup", "wdivup"),
                    (2, _divides(lambda a, b: a * 10**18 // b))),
    **dict.fromkeys(("raymul", "rmul", "mulray"), (2, lambda a, b: a * b // 10**27)),
    **dict.fromkeys(("raydiv", "rdiv", "divray"), (2, _divides(lambda a, b: a * 10**27 // b))),
    "log2": (1, _log(2)),
    "log10": (1, _log(10)),
    "log256": (1, _log(256)),
    "min": (2, min),
    "max": (2, max),
    **dict.fromkeys(("average", "avg"), (2, lambda a, b: (a + b) // 2)),
    **dict.fromkeys(("absdiff", "dist"), (2, lambda a, b: abs(a - b))),
}


def _root(x: Fraction) -> Fraction:
    if x < 0:
        raise NoValue
    # Enough digits that the root of the scaled integer is exact to 160 of them.
    scale = 10 ** (160 + max(0, len(str(x.denominator)) - len(str(x.numerator))))
    return Fraction(isqrt(x.numerator * scale**2 // x.denominator), scale)


def _ln(x: Fraction) -> Fraction:
    if x <= 0:
        raise NoValue
    value = _PRECISE.divide(Decimal(x.numerator), Decimal(x.denominator))
    return Fraction(_PRECISE.ln(value))


def _quotient(a: Fraction, b: Fraction) -> Fraction:
    if b == 0:
        raise NoValue
    return a / b


_FLOAT: dict[str, tuple[int, Callable[..., Fraction | bool]]] = {
    **dict.fromkeys(("add", "plus"), (2, lambda a, b: a + b)),
    **dict.fromkeys(("sub", "minus"), (2, lambda a, b: a - b)),
    **dict.fromkeys(("mul", "mull", "times"), (2, lambda a, b: a * b)),
    **dict.fromkeys(("div", "divl"), (2, _quotient)),
    "sqrt": (1, _root),
    "ln": (1, _ln),
    "abs": (1, abs),
    **dict.fromkeys(("neg", "negate"), (1, lambda a: -a)),
    **dict.fromkeys(("eq", "equals", "isequal"), (2, lambda a, b: a == b)),
    **dict.fromkeys(("lt", "lessthan"), (2, lambda a, b: a < b)),
    **dict.fromkeys(("le", "lte"), (2, lambda a, b: a <= b)),
    **dict.fromkeys(("gt", "greaterthan"), (2, lambda a, b: a > b)),
    **dict.fromkeys(("ge", "gte"), (2, lambda a, b: a >= b)),
}


# ── finding the functions ───────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Case:
    """One library function, how to call it, and the inputs to call it with."""

    id: str
    function: str
    library: str
    file: str
    line: int
    shape: str  # "integer" | "float" | "encode"
    returns: str
    params: tuple[str, ...]
    #: Integers, or (mantissa, exponent) pairs flattened.
    inputs: tuple[tuple[int, ...], ...]


@dataclass(frozen=True, slots=True)
class FloatFormat:
    """How a library turns a decimal number into its own type and back."""

    type: str
    encode: str  # "Library.function"
    decode: str


@dataclass(frozen=True, slots=True)
class Suite:
    """What one generated file checks: a float type, or the integers of one library."""

    cases: tuple[Case, ...]
    #: ``(file, library)`` to import.
    libraries: tuple[tuple[str, str], ...]
    float: FloatFormat | None = None


_LIBRARY_RE = re.compile(r"\blibrary\s+(\w+)\s*\{")
_VALUE_TYPE_RE = re.compile(r"\btype\s+(\w+)\s+is\s+u?int\d*\s*;")
_INT_TYPE_RE = re.compile(r"^(u?)int(\d*)$")


def _returned(mods: str) -> tuple[str, ...]:
    m = re.search(r"\breturns\s*\(([^)]*)\)", mods)
    return tuple(p.split()[0] for p in m.group(1).split(",") if p.strip()) if m else ()


def _body(text: str, start: int) -> str:
    depth = 0
    for i in range(start, len(text)):
        depth += (text[i] == "{") - (text[i] == "}")
        if depth == 0:
            return text[: i + 1]
    return text


def _library_functions(
    sources: Iterable[tuple[str, str]],
) -> list[tuple[str, str, Function, tuple[str, ...]]]:
    """``(file, library, function, parameter types)`` of all that can be called."""
    out = []
    for path, text in sources:
        for m in _LIBRARY_RE.finditer(text):
            # Blank what is in front, so the lines stay those of the file.
            body = re.sub(r"[^\n]", " ", text[: m.end()]) + _body(text, m.end() - 1)[m.end():]
            for fn in parse_functions(body, path):
                if "private" in fn.mods or not re.search(r"\b(?:pure|view)\b", fn.mods):
                    continue
                out.append((path, m.group(1), fn, tuple(p.type.split()[0] for p in fn.params)))
    return out


def select(sources: Sequence[tuple[str, str]]) -> list[Suite]:
    """The library functions whose exact result is known. Pure."""
    value_types = {n for _p, text in sources for n in _VALUE_TYPE_RE.findall(text)}
    functions = _library_functions(sources)
    signed = ("int", "int256")
    floats: list[FloatFormat] = []
    for name in sorted(value_types):
        enc = [(lib, fn) for _p, lib, fn, params in functions
               if len(params) == 2 and set(params) <= set(signed) and _returned(fn.mods) == (name,)]
        dec = [(lib, fn) for _p, lib, fn, params in functions
               if params == (name,) and len(r := _returned(fn.mods)) == 2 and set(r) <= set(signed)]
        if enc and dec:
            floats.append(FloatFormat(
                name, f"{enc[0][0]}.{enc[0][1].name}", f"{dec[0][0]}.{dec[0][1].name}"))

    groups: dict[tuple[str, str], list[Case]] = {}
    taken: set[tuple[str, str, str, tuple[str, ...]]] = set()
    count = 0
    for path, lib, fn, params in functions:
        returns = _returned(fn.mods)
        key = (path, lib, fn.name, params)
        if len(returns) != 1 or key in taken:
            continue
        chosen = _shape(lib, fn.name, params, returns[0], floats)
        if chosen is None:
            continue
        taken.add(key)
        fmt, shape, inputs = chosen
        case = Case(f"{lib}_{fn.name}_{count}", fn.name, lib, path, fn.line, shape,
                    returns[0], params, tuple(inputs))
        count += 1
        groups.setdefault(("", fmt.type) if fmt else (path, lib), []).append(case)

    suites = []
    for (path, name), cases in groups.items():
        fmt = None if path else next(f for f in floats if f.type == name)
        libraries = {(c.file, c.library) for c in cases}
        if fmt:
            # The coders can be in a library that has no case of its own.
            coders = {fmt.encode.split(".")[0], fmt.decode.split(".")[0]}
            named = {lib for _file, lib in libraries}
            libraries |= {(p, lib) for p, lib, _fn, _t in functions if lib in coders - named}
        suites.append(Suite(tuple(cases), tuple(sorted(libraries)), fmt))
    return suites


def _shape(
    library: str, name: str, params: tuple[str, ...], returns: str,
    floats: Sequence[FloatFormat],
) -> tuple[FloatFormat | None, str, list[tuple[int, ...]]] | None:
    """``(float format, shape, inputs)`` for a function whose name is known."""
    word = name.lower().replace("_", "")
    for fmt in floats:
        if f"{library}.{name}" == fmt.encode:
            return fmt, "encode", _encode_inputs()
        known = _FLOAT.get(word)
        if known and params == (fmt.type,) * known[0] and returns in (fmt.type, "bool"):
            return fmt, "float", _float_inputs(known[0])
    known_int = _INTEGER.get(word)
    if (known_int and len(params) == known_int[0] and _INT_TYPE_RE.match(returns)
            and all(_INT_TYPE_RE.match(p) for p in params)):
        return None, "integer", _integer_inputs(params)
    return None


# ── inputs ──────────────────────────────────────────────────────────────────
#
# Fixed, not fuzzed: the same inputs on every run, so a result can be looked up and
# two versions of a library can be compared.

_COUNT = 160


def _integer_inputs(params: Sequence[str]) -> list[tuple[int, ...]]:
    rng = random.Random(0)
    ranges = []
    for p in params:
        m = _INT_TYPE_RE.match(p)
        bits = int(m.group(2) or 256) if m else 256
        ranges.append(bits if m and m.group(1) else bits - 1)

    def pick(bits: int) -> int:
        size = rng.randint(0, bits)
        edge = (1 << size) + rng.choice((-1, 0, 1))
        value = rng.choice((edge, rng.getrandbits(size) if size else 0, 10 ** rng.randint(0, 24)))
        return max(0, min(value, (1 << bits) - 1))

    edges = [tuple(min(v, (1 << b) - 1) for b in ranges) for v in (0, 1, 2, 3, 4, _WORD - 1)]
    return edges + [tuple(pick(b) for b in ranges) for _ in range(_COUNT)]


def _number(rng: random.Random) -> tuple[int, int]:
    digits = rng.choice((1, 2, 18, 37, 38, 39, 55, 71, 72, 73, 76))
    mantissa = rng.randrange(10 ** (digits - 1), 10**digits)
    # The place of the first digit. Mostly amounts of everyday size, sometimes not.
    size = rng.randint(-60, 60) if rng.random() < 0.8 else rng.randint(-1500, 1500)
    return rng.choice((mantissa, mantissa, -mantissa)), size - digits


def _encode_inputs() -> list[tuple[int, ...]]:
    rng = random.Random(1)
    return [(0, 0), (1, 0), (-1, 0), *(_number(rng) for _ in range(_COUNT))]


def _float_inputs(arity: int) -> list[tuple[int, ...]]:
    rng = random.Random(2)
    # One number written with few and with many digits: a format with two sizes can
    # hold it in both.
    one = [(10**d, -d) for d in (0, 37, 71)]
    if arity == 1:
        near = [(10**37 + 1, -37), (10**71 - 1, -71), (10**71 + 1, -71)]
        return [(0, 0), *one, *near, (-1, 0), *(_number(rng) for _ in range(_COUNT))]
    pairs: list[tuple[int, ...]] = [(*a, *b) for a in [*one, (0, 0)] for b in [*one, (0, 0)]]
    for _ in range(_COUNT):
        m, e = _number(rng)
        other = _number(rng)
        if rng.random() < 0.4:
            m, e = rng.randrange(1, 10**20), rng.randint(-60, 20)
            zeros = rng.randint(1, 55)
            other = (m * 10**zeros, e - zeros)
        pairs.append((m, e, *other))
    return pairs


# ── the generated contract ──────────────────────────────────────────────────


def _call_body(suite: Suite, case: Case) -> tuple[str, str, str]:
    """``(parameters, return type, expression)`` of the function that calls *case*."""
    target = f"{case.library}.{case.function}"
    if case.shape == "integer":
        args = ", ".join(f"{t}(uint256(w[{i}]))" if t.startswith("u")
                         else f"{t}(w[{i}])" for i, t in enumerate(case.params))
        wide = "uint256" if case.returns.startswith("u") else "int256"
        return "int256[] memory w", wide, f"{wide}({target}({args}))"
    fmt = suite.float
    assert fmt is not None  # only a float suite holds the other two shapes
    if case.shape == "encode":
        return "int256[] memory w", "int256, int256", f"{fmt.decode}({fmt.encode}(w[0], w[1]))"
    args = ", ".join(f"{fmt.encode}(w[{2 * i}], w[{2 * i + 1}])" for i in range(len(case.params)))
    if case.returns == "bool":
        return "int256[] memory w", "bool", f"{target}({args})"
    return "int256[] memory w", "int256, int256", f"{fmt.decode}({target}({args}))"


def _packed(inputs: Iterable[tuple[int, ...]]) -> str:
    return "".join(f"{v % _WORD:064x}" for row in inputs for v in row)


def generate_suite(suite: Suite, *, pragma: str, imports: str) -> str:
    """The Foundry suite: a contract that calls the library, and one test per case."""
    calls, tests = [], []
    if fmt := suite.float:
        calls.append(f"""\
    function decoded(int256[] memory w) external pure returns (int256, int256) {{
        return {fmt.decode}({fmt.encode}(w[0], w[1]));
    }}""")
    for case in suite.cases:
        params, returns, expression = _call_body(suite, case)
        calls.append(f"""\
    function {case.id}({params}) external pure returns ({returns}) {{
        return {expression};
    }}""")
        width = len(case.inputs[0])
        lines = [f'        _run("{case.id}", calls.{case.id}.selector, {width}, '
                 f'hex"{_packed(case.inputs)}");']
        if case.shape == "float":
            numbers = [row[i:i + 2] for row in case.inputs for i in range(0, width, 2)]
            lines.append(f'        _run("{case.id}_in", calls.decoded.selector, 2, '
                         f'hex"{_packed(numbers)}");')
        tests.append(f"    function test_{case.id}() public view {{\n" + "\n".join(lines) + "\n    }")
    # By name: a file can hold other contracts, whose names would clash.
    files = "\n".join(f'import {{{lib}}} from "{path}";' for path, lib in suite.libraries)
    return f"""// SPDX-License-Identifier: MIT
// Generated by audit-core: library functions against exact arithmetic.
// Each test logs its results. The comparison is made outside, so none of them fails.
pragma solidity {pragma};

{imports}
import "forge-std/console.sol";
{files}

contract {_CALLS_CONTRACT} {{
{(chr(10) * 2).join(calls)}
}}

contract {SUITE_CONTRACT} is Test {{
    {_CALLS_CONTRACT} internal calls;

    function setUp() public {{
        calls = new {_CALLS_CONTRACT}();
    }}

    function _run(string memory id, bytes4 selector, uint256 width, bytes memory packed) internal view {{
        uint256 rows = packed.length / 32 / width;
        for (uint256 r = 0; r < rows; r++) {{
            int256[] memory w = new int256[](width);
            for (uint256 i = 0; i < width; i++) {{
                int256 word;
                uint256 at = 32 * (r * width + i + 1);
                assembly {{
                    word := mload(add(packed, at))
                }}
                w[i] = word;
            }}
            (bool ok, bytes memory out) = address(calls).staticcall{{gas: 30_000_000}}(
                abi.encodeWithSelector(selector, w)
            );
            string memory status = !ok ? "revert" : out.length == 0 ? "empty" : "ok";
            if (!ok) out = "";
            console.log(string(abi.encodePacked(
                "{_TAG}|", id, "|", vm.toString(r), "|", status, "|", vm.toString(out))));
        }}
    }}

{(chr(10) * 2).join(tests)}
}}
"""


# ── the comparison ──────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Result:
    status: str
    words: tuple[int, ...] = ()


def _signed(word: int) -> int:
    return word - _WORD if word >= _WORD // 2 else word


def parse_results(text: str) -> dict[tuple[str, int], Result]:
    """``{(case, row): result}`` from the output of ``forge test -vv``. Pure."""
    out = {}
    for m in _LINE_RE.finditer(text or ""):
        data = m.group(4)
        words = tuple(int(data[i:i + 64], 16) for i in range(0, len(data), 64))
        out[m.group(1), int(m.group(2))] = Result(m.group(3), words)
    return out


@dataclass(frozen=True, slots=True)
class _Wrong:
    kind: str
    input: str
    got: str
    expected: str
    #: How far off, to pick the example worth showing.
    size: float


def _decimal(value: Fraction) -> str:
    if value.denominator == 1 and abs(value) < 10**24:
        return str(value.numerator)
    number = Context(prec=20, Emax=10**9, Emin=-(10**9)).divide(
        Decimal(value.numerator), Decimal(value.denominator))
    return f"{number:e}"


def _real(words: Sequence[int]) -> Fraction:
    mantissa, exponent = _signed(words[0]), _signed(words[1])
    # A broken exponent can be any int256, and 10 to that power does not fit anywhere.
    if abs(exponent) > 100_000:
        exponent = 100_000 if exponent > 0 else -100_000
    return Fraction(mantissa) * Fraction(10) ** exponent


def _judge_integer(case: Case, row: tuple[int, ...], result: Result) -> _Wrong | None:
    shown = ", ".join(map(str, row))
    try:
        exact = _INTEGER[case.function.lower().replace("_", "")][1](*row)
    except NoValue:
        # A division by zero that answers is common on purpose, and says so.
        return None
    if result.status == "empty":
        return _Wrong("no-result", shown, "nothing", str(exact), 1e9)
    got = _signed(result.words[0]) if case.returns.startswith("int") else result.words[0]
    if abs(got - exact) <= 1:
        return None
    return _Wrong("wrong-value", shown, str(got), str(exact),
                  float(min(abs(Fraction(got - exact, max(abs(exact), 1))), Fraction(10**9))))


def _judge_float(
    case: Case, row: tuple[int, ...], inputs: Sequence[Fraction], result: Result,
    digits: tuple[int, int],
) -> _Wrong | None:
    shortest, longest = digits
    name = case.function.lower().replace("_", "")
    # As written: two ways to write one number are not the same input here.
    shown = ", ".join(
        f"{row[i]} * 10^{row[i + 1]}" if row[i + 1] else str(row[i])
        for i in range(0, len(row), 2))
    exact: Fraction | bool | None
    try:
        exact = inputs[0] if case.shape == "encode" else _FLOAT[name][1](*inputs)
    except NoValue:
        exact = None
    expected = ("no value" if exact is None else str(exact).lower() if isinstance(exact, bool)
                else _decimal(exact))
    if result.status == "empty":
        return _Wrong("no-result", shown, "nothing", expected, 1e9)
    if case.returns == "bool":
        answer = bool(result.words[0])
        if answer == exact:
            return None
        return _Wrong("wrong-answer", shown, str(answer).lower(), expected, 1.0)
    value = _real(result.words)
    if exact is None:
        return _Wrong("answer-without-value", shown, _decimal(value), expected, 1.0)
    # A sum that cancels and a logarithm near one lose digits of the result, however
    # exact the inputs are taken. There the inputs set the scale.
    if name in ("add", "sub", "plus", "minus"):
        scale = max(abs(x) for x in inputs)
    else:
        scale = max(abs(Fraction(exact)), Fraction(name == "ln"))
    off = abs(value - Fraction(exact)) / scale if scale else abs(value)
    size = float(min(off, Fraction(10**9)))
    if off >= Fraction(1, 10 ** (shortest - _SPARE_DIGITS)):
        return _Wrong("wrong-value", shown, _decimal(value), expected, size)
    if case.shape == "encode" and off and len(str(abs(row[0])).rstrip("0")) <= longest:
        return _Wrong("lost-digits", shown,
                      f"{_signed(result.words[0])} * 10^{_signed(result.words[1])}",
                      "the same number, which the format can hold", size)
    return None


_NOTES = {
    "no-result": "ends the caller's whole transaction and reports success, as `stop()` "
                 "in an internal function does; nothing after the call runs",
    "answer-without-value": "returns a number where the function has none, instead of "
                            "reverting",
    "wrong-answer": "compares two numbers wrongly",
    "wrong-value": "returns a value away from the exact one by more than rounding",
    "lost-digits": "drops digits that its own format can hold",
}


def _digits(
    suite: Suite, results: dict[tuple[str, int], Result],
) -> tuple[int, int] | None:
    """The fewest digits the format cuts a number down to, and the most it holds."""
    held, cut = [], []
    for case in suite.cases:
        if case.shape != "encode":
            continue
        for i, row in enumerate(case.inputs):
            result = results.get((case.id, i))
            if result is None or result.status != "ok" or not _signed(result.words[0]):
                continue
            length = len(str(abs(_signed(result.words[0]))))
            held.append(length)
            if len(str(abs(row[0])).rstrip("0")) > length:
                cut.append(length)
    return (min(cut or [max(held)]), max(held)) if held else None


def check(suite: Suite, results: dict[tuple[str, int], Result]) -> list[MathLibraryCheck]:
    """One row per function: how many inputs ran, and what was wrong. Pure.

    A function whose results are missing has ``inputsRun: 0``, which is not a pass.
    """
    digits = _digits(suite, results)
    out = []
    for case in suite.cases:
        wrong: dict[str, list[_Wrong]] = {}
        ran = reverted = 0
        for i, row in enumerate(case.inputs):
            result = results.get((case.id, i))
            if result is None:
                continue
            if result.status == "revert":
                reverted += 1
                continue
            if case.shape == "integer":
                found = _judge_integer(case, row, result)
            else:
                inputs = _float_values(case, i, row, results)
                if inputs is None or digits is None:
                    continue
                found = _judge_float(case, row, inputs, result, digits)
            ran += 1
            if found:
                wrong.setdefault(found.kind, []).append(found)
        problems: list[dict] = []
        note = ""
        # A bug leaves many inputs right. A number in another scale leaves almost none.
        if case.shape == "integer" and len(wrong.get("wrong-value", ())) > 0.95 * ran:
            note = (f"{case.function} differs from its name's result on almost every input, so it "
                    f"computes something else, such as a number in another scale")
            wrong.pop("wrong-value")
        for kind, rows in sorted(wrong.items()):
            worst = max(rows, key=lambda w: (w.size, -len(w.input)))
            problems.append({
                "kind": kind, "count": len(rows), "note": _NOTES[kind],
                "input": worst.input, "got": worst.got, "expected": worst.expected,
            })
        out.append(MathLibraryCheck(
            function=case.function, library=case.library, file=case.file, line=case.line,
            inputsRun=ran, reverted=reverted, problems=problems, notComparable=note))
    return out


def _float_values(
    case: Case, i: int, row: tuple[int, ...], results: dict[tuple[str, int], Result],
) -> list[Fraction] | None:
    """The numbers the function got, or ``None`` when one could not be encoded."""
    if case.shape == "encode":
        return [Fraction(row[0]) * Fraction(10) ** row[1]]
    arity = len(row) // 2
    decoded = [results.get((f"{case.id}_in", i * arity + k)) for k in range(arity)]
    if any(d is None or d.status != "ok" for d in decoded):
        return None
    return [_real(d.words) for d in decoded if d is not None]
