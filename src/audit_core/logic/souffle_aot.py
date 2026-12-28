"""The p3 Datalog programs as native Soufflé binaries (BAS-FIX-01).

``souffle -o`` takes seconds and the binary milliseconds, so the programs are compiled
once, when the service starts, into ``BASANOS_SOUFFLE_AOT_CACHE``. A binary is named
after the digest of its program: a changed rule can never run an old binary.

It gives a second opinion and does not replace the Python engine, which also says
*why* a row holds. The two were written independently; where they differ, one is wrong,
and the scan says so instead of picking one.
"""

from __future__ import annotations

import csv
import hashlib
import os
import re
import tempfile
from collections.abc import Iterable, Mapping
from pathlib import Path

from audit_core.artifact_io import write_text
from audit_core.runner import run, which

CACHE_VAR = "BASANOS_SOUFFLE_AOT_CACHE"

AOT = "souffle_aot"
INTERPRETED = "souffle"
PYTHON = "python"

Rows = Mapping[str, Iterable[tuple[object, ...]]]

_DECL_RE = re.compile(r"^\s*\.decl\s+(\w+)\s*\(", re.MULTILINE)
_OUTPUT_RE = re.compile(r"^\s*\.output\s+(\w+)", re.MULTILINE)
_HEAD_RE = re.compile(r"^(\w+)\s*\(", re.MULTILINE)


def core_programs() -> dict[str, str]:
    from audit_core.logos_kernel_bridge import UNIVERSAL_CPG_SOUFFLE_PACK
    from audit_core.substrates.p3_detectors import _TAINT_SOUFFLE_PROGRAM

    return {"taint": _TAINT_SOUFFLE_PROGRAM, "cpg-universal": UNIVERSAL_CPG_SOUFFLE_PACK}


def souffle_binary() -> str:
    """``souffle`` on ``PATH``, or the one Logos installed for itself."""
    if which("souffle"):
        return "souffle"
    roots = [os.environ.get("LOGOS_TOOLCHAIN", ""),
             str(Path.home() / ".local" / "share" / "logos" / "toolchain")]
    for root in filter(None, roots):
        for found in sorted(Path(root).glob("souffle*/usr/bin/souffle"), reverse=True):
            if os.access(found, os.X_OK):
                return str(found)
    return ""


def cache_dir() -> Path | None:
    """Where the binaries are, or ``None`` when the operator named no place."""
    raw = os.environ.get(CACHE_VAR, "").strip()
    return Path(raw) if raw else None


def inputs(program: str) -> list[str]:
    """The relations that no rule or fact in *program* derives."""
    derived = set(_HEAD_RE.findall(program))
    return [name for name in _DECL_RE.findall(program) if name not in derived]


def executable_program(program: str) -> str:
    return program + "".join(f".input {name}\n" for name in inputs(program))


def _binary_path(name: str, program: str, cache: Path) -> Path:
    digest = hashlib.sha256(executable_program(program).encode()).hexdigest()[:16]
    return cache / f"{name}-{digest}"


def compiled(name: str, program: str) -> Path | None:
    cache = cache_dir()
    if cache is None:
        return None
    path = _binary_path(name, program, cache)
    return path if path.is_file() and os.access(path, os.X_OK) else None


def precompile() -> dict[str, str]:
    """Compile what is missing. Program name -> why it has no binary, ``""`` when it has."""
    cache = cache_dir()
    if cache is None:
        return dict.fromkeys(core_programs(), f"{CACHE_VAR} is not set")
    souffle = souffle_binary()
    out: dict[str, str] = {}
    for name, program in core_programs().items():
        if compiled(name, program):
            out[name] = ""
        elif not souffle:
            out[name] = "souffle is not installed"
        else:
            out[name] = _compile(souffle, name, program, cache)
    return out


def _headers(souffle: str) -> dict[str, str]:
    """Where the C++ headers are, for a Soufflé unpacked outside its own prefix.

    The copy that Logos installs is built for ``/usr`` and lies elsewhere.
    """
    include = Path(souffle).parent.parent / "include"
    if not (include / "souffle").is_dir():
        return {}
    given = os.environ.get("CPLUS_INCLUDE_PATH", "")
    return {"CPLUS_INCLUDE_PATH": f"{include}:{given}" if given else str(include)}


def _compile(souffle: str, name: str, program: str, cache: Path) -> str:
    try:
        cache.mkdir(parents=True, exist_ok=True)
        # In the cache folder, so that the rename is atomic: a second service that
        # starts at the same time must never execute half a binary.
        with tempfile.TemporaryDirectory(prefix=".build-", dir=cache) as tmp:
            source = Path(tmp) / f"{name}.dl"
            write_text(source, executable_program(program))
            built = Path(tmp) / name
            done = run([souffle, "--no-preprocessor", "-o", str(built), str(source)],
                       cwd=Path(tmp), timeout=300, env=_headers(souffle))
            if done.returncode != 0 or not built.is_file():
                return ((done.stderr or done.stdout or "").strip()[-300:]
                        or f"souffle ended with code {done.returncode}")
            built.replace(_binary_path(name, program, cache))
    except OSError as exc:
        return str(exc)
    return ""


def engine() -> str:
    """The best Datalog engine that every core program can run on here."""
    if all(compiled(name, program) for name, program in core_programs().items()):
        return AOT
    return INTERPRETED if souffle_binary() else PYTHON


def evaluate(name: str, program: str, facts: Rows) -> dict[str, set[tuple[str, ...]]] | None:
    """The ``.output`` relations of *program* over *facts* from its native binary.

    ``None`` when there is no binary, it fails, or a value holds a tab or a line
    break, which the format of the fact files cannot express.
    """
    binary = compiled(name, program)
    if binary is None:
        return None
    rows = {pred: [tuple(str(v) for v in row) for row in facts.get(pred, ())]
            for pred in inputs(program)}
    if any(c in v for table in rows.values() for row in table for v in row for c in "\t\n\r"):
        return None
    with tempfile.TemporaryDirectory(prefix="audit-core-souffle-") as tmp:
        given, found = Path(tmp) / "facts", Path(tmp) / "out"
        given.mkdir()
        found.mkdir()
        for pred, table in rows.items():
            write_text(given / f"{pred}.facts", "".join("\t".join(r) + "\n" for r in table))
        done = run([str(binary), "-F", str(given), "-D", str(found)], cwd=Path(tmp), timeout=120)
        if done.returncode != 0:
            return None
        out: dict[str, set[tuple[str, ...]]] = {}
        for pred in _OUTPUT_RE.findall(program):
            path = found / f"{pred}.csv"
            if not path.is_file():
                return None
            with path.open(encoding="utf-8", newline="") as stream:
                out[pred] = {tuple(r) for r in csv.reader(
                    stream, delimiter="\t", quoting=csv.QUOTE_NONE)}
        return out


def cross_check(
    name: str, program: str, facts: Rows, output: str, ours: set[tuple[str, ...]],
) -> dict[str, object]:
    """The artifact fields that say which engines derived *output*, and whether they agree."""
    native = evaluate(name, program, facts)
    if native is None:
        return {"datalogEngine": PYTHON}
    theirs = native[output]
    fields: dict[str, object] = {"datalogEngine": AOT, "enginesAgree": ours == theirs}
    if ours != theirs:
        fields["engineDisagreement"] = {
            "onlyPython": sorted(map(list, ours - theirs)),
            "onlySouffle": sorted(map(list, theirs - ours)),
        }
    return fields
