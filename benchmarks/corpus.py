#!/usr/bin/env python3
"""Fetch a pinned public corpus and write its labels as audit-core ground truth.

    python benchmarks/corpus.py web3bugs WORK [--targets FILE]
    python benchmarks/corpus.py evmbench WORK [--targets FILE]

Writes WORK/ground_truth/<target>.json and WORK/src/<target>/ for both.
The labels stay outside src/, so an audit of a target cannot read the answers.
Contest code is fetched and never committed here: each target keeps its own licence.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PINS = json.loads((HERE / "pins.json").read_text())
#: Where a bug is, for labels whose source gives no link: ``File.sol:function``,
#: read off the contest reports by hand. Names, because they can be reviewed.
LOCI = json.loads((HERE / "loci.json").read_text())

_TITLE = re.compile(r"^#\s*\[?([HM]-\d+)\]?[:.]?\s*(.+)$", re.MULTILINE)
_LINK = re.compile(r"github\.com/[\w.-]+/([\w.-]+)/blob/([\w.-]+)/([^)\]\s#]+\.(?:sol|vy))"
                   r"#L(\d+)(?:C\d+)?(?:-L(\d+))?")
_SOURCE = {".sol", ".vy", ".toml", ".json", ".js", ".ts", ".txt", ".circom", ".yul"}


def git(*args: str, cwd: Path | None = None) -> None:
    subprocess.run(["git", *args], cwd=cwd, check=True, timeout=900)


def checkout(url: str, commit: str, into: Path, paths: list[str]) -> Path:
    """*paths* of one commit, without the rest of the repository."""
    if not (into / ".git").is_dir():
        into.mkdir(parents=True, exist_ok=True)
        git("init", "-q", cwd=into)
        git("remote", "add", "origin", url, cwd=into)
    git("sparse-checkout", "set", "--no-cone", *[f"/{p}" for p in paths], cwd=into)
    git("fetch", "-q", "--depth=1", "--filter=blob:none", "origin", commit, cwd=into)
    git("checkout", "-q", "--force", "FETCH_HEAD", cwd=into)
    return into


def loci(text: str, target: str) -> list[dict]:
    """The source ranges a finding links to, first section only.

    Judges and wardens link to other code further down, in the discussion. A link
    to a branch counts only in the contest's own repository: findings also cite
    upstream projects that way.
    """
    seen: dict[tuple, None] = {}
    for repo, ref, file, start, end in _LINK.findall(text.split("\n## ", 1)[0]):
        if repo != target and not re.fullmatch(r"[0-9a-f]{40}", ref):
            continue
        seen[(file.rsplit("/", 1)[-1], int(start), int(end or start))] = None
    return [{"file": f, "start": s, "end": e} for f, s, e in seen]


def evmbench_labels(audit: Path) -> dict:
    """Labels from ``findings/H-01.md``: the title is the description."""
    bugs = []
    for path in sorted((audit / "findings").glob("[HM]-*.md")):
        text = path.read_text(encoding="utf-8", errors="replace")
        title = _TITLE.search(text)
        if title:
            bugs.append({"bugId": path.stem, "category": "?", "loci": loci(text, audit.name),
                         "description": title.group(2).strip()})
    return {"target": audit.name, "bugs": bugs}


def web3bugs_labels(results: Path) -> dict[str, dict]:
    """Labels from ``results/bugs.csv``, keyed by contest number."""
    out: dict[str, dict] = {}
    with (results / "bugs.csv").open(newline="", encoding="utf-8") as f:
        for raw in csv.DictReader(f, skipinitialspace=True):
            row = {k.strip(): v.strip() for k, v in raw.items()
                   if isinstance(k, str) and isinstance(v, str)}
            contest = row["Contest ID"]
            label = row.get("Bug Label", "")[:1].upper()
            out.setdefault(contest, {"target": f"web3bugs-{contest}", "bugs": []})["bugs"].append({
                "bugId": row["Bug ID"], "category": label if label in "LSO" and label else "?",
                "description": row["Bug Description"], "reference": row.get("Reference", "")})
    return out


def function_ranges(text: str, name: str) -> list[tuple[int, int]]:
    """First and last line of every body of *name*, overloads included."""
    # Same length, so that an offset is still the offset in the file.
    code = re.sub(r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\\n])*\"",
                  lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.DOTALL)
    out = []
    head = "constructor" if name == "constructor" else rf"function\s+{re.escape(name)}"
    for m in re.finditer(rf"\b{head}\s*\(", code):
        opening = re.compile(r"[{;]").search(code, m.end())
        if opening is None or opening.group() == ";":
            continue
        depth, at = 1, opening.end()
        while depth and at < len(code):
            depth += {"{": 1, "}": -1}.get(code[at], 0)
            at += 1
        out.append((code.count("\n", 0, m.start()) + 1, code.count("\n", 0, at) + 1))
    return out


def locate(source: Path, refs: list[str]) -> list[dict]:
    """The ranges *refs* name below *source*. A reference to nothing is an error."""
    out = []
    for ref in refs:
        file, _, name = ref.rpartition(":")
        found = [(path.name, *r) for path in sorted(source.rglob(Path(file).name))
                 if f"/{path.relative_to(source).as_posix()}".endswith(f"/{file}")
                 for r in function_ranges(path.read_text(encoding="utf-8", errors="replace"), name)]
        if not found:
            sys.exit(f"error: benchmarks/loci.json: no {ref} in {source.name}")
        out += [{"file": f, "start": s, "end": e} for f, s, e in found]
    return out


def add_loci(labels: dict, source: Path) -> dict:
    """*labels* with a place for each bug that had none."""
    known = LOCI.get(labels["target"], {})
    for bug in labels["bugs"]:
        if not bug.get("loci"):
            bug["loci"] = locate(source, known.get(bug["bugId"], []))
    return labels


def write_labels(root: Path, labels: dict) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / f"{labels['target']}.json").write_text(json.dumps(labels, indent=2) + "\n")


def copy_sources(source: Path, into: Path) -> None:
    """Sources and build files. Links are dropped: they may point anywhere."""
    def skip(folder: str, names: list[str]) -> set[str]:
        return {n for n in names if (p := Path(folder) / n).is_symlink()
                or n in {".git", "node_modules"}
                or (p.is_file() and p.suffix not in _SOURCE)}
    if into.exists():
        shutil.rmtree(into)
    shutil.copytree(source, into, ignore=skip)


def fetch(corpus: str, work: Path, targets: list[str]) -> None:
    pin, root = PINS[corpus], work
    if corpus == "web3bugs":
        repo = checkout(pin["url"], pin["commit"], root / "clones" / corpus,
                        ["results", *[f"contracts/{t}" for t in targets]])
        labels = web3bugs_labels(repo / "results")
        for t in targets:
            copy_sources(repo / "contracts" / t, root / "src" / f"web3bugs-{t}")
            write_labels(root / "ground_truth",
                         add_loci(labels[t], root / "src" / f"web3bugs-{t}"))
        return
    base = "project/evmbench/audits"
    repo = checkout(pin["url"], pin["commit"], root / "clones" / corpus,
                    [f"{base}/{t}/findings" for t in targets])
    for t in targets:
        labels = evmbench_labels(repo / base / t)
        commit = pin["sources"].get(t)
        if not commit:
            sys.exit(f"error: benchmarks/pins.json pins no source commit for {t}")
        source = checkout(f"{pin['sourceOrg']}/{t}.git", commit, root / "clones" / t, ["*"])
        copy_sources(source, root / "src" / t)
        write_labels(root / "ground_truth", add_loci(labels, root / "src" / t))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("corpus", choices=sorted(PINS))
    parser.add_argument("work", type=Path)
    parser.add_argument("--targets", default="", help="Comma-separated; default: the pinned slice")
    args = parser.parse_args()
    wanted = [t for t in args.targets.split(",") if t] or PINS[args.corpus]["slice"]
    fetch(args.corpus, args.work.resolve(), wanted)


if __name__ == "__main__":
    main()
