"""Self-declared fork provenance reaching the fork-delta artefact.

Two defects found on the BOB bounty target, where a nine-project container repo
declared its real lineages in places the module either could not read or read
and then discarded.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.phases.p1_fingerprinting.fork_delta import (
    base_source,
    gather_provenance_docs,
    run_fork_delta,
    self_declared_upstreams,
)

BASE = base_source("uniswap-v2-core", "1.0.0", "UniswapV2ERC20")

# The line this whole file exists for, verbatim from the target.
BITCOIN_SPV_README = (
    "## bitcoin-spv\n\n"
    "> Forked from [keep-network/bitcoin-spv]"
    "(https://github.com/keep-network/bitcoin-spv) which was forked from "
    "[summa-tx/bitcoin-spv](https://github.com/summa-tx/bitcoin-spv).\n"
)

CONTRACT = (
    "pragma solidity 0.8.20;\n"
    "contract Relay { function ready() external view returns (bool) {} }\n"
)


# -- #3832 — a nested project's README is provenance too ---------------------


def test_a_nested_project_readme_is_read(tmp_path: Path):
    """`source_roots` has handled a container repo since #3341, but the doc
    gather still looked only at `<repo>/README.md`. The BOB target had no
    root-level README at all and nine nested projects, one of which declared
    its whole lineage in `repo/bitcoin-spv/README.md`."""
    proj = tmp_path / "repo" / "bitcoin-spv"
    (proj / "src").mkdir(parents=True)
    (proj / "src" / "Relay.sol").write_text(CONTRACT)
    (proj / "README.md").write_text(BITCOIN_SPV_README)

    docs = gather_provenance_docs(tmp_path)
    assert [d[0] for d in docs] == ["repo/bitcoin-spv/README.md"]
    assert [d["repo"] for d in self_declared_upstreams(docs)] == [
        "keep-network/bitcoin-spv", "summa-tx/bitcoin-spv",
    ]


def test_a_root_level_readme_still_wins_first(tmp_path: Path):
    """The single-project shape this always handled must not regress."""
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Relay.sol").write_text(CONTRACT)
    (tmp_path / "README.md").write_text(BITCOIN_SPV_README)

    assert [d[0] for d in gather_provenance_docs(tmp_path)] == ["README.md"]


def test_a_nested_docs_dir_is_read(tmp_path: Path):
    proj = tmp_path / "packages" / "core"
    (proj / "src").mkdir(parents=True)
    (proj / "src" / "Relay.sol").write_text(CONTRACT)
    (proj / "docs").mkdir()
    (proj / "docs" / "lineage.md").write_text(BITCOIN_SPV_README)

    docs = gather_provenance_docs(tmp_path)
    assert [d[0] for d in docs] == ["packages/core/docs/lineage.md"]


def test_no_doc_anywhere_is_still_empty(tmp_path: Path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Relay.sol").write_text(CONTRACT)
    assert gather_provenance_docs(tmp_path) == []


# -- #3833 — an incidental match must not delete the pointer -----------------


DECLARES_TBTC = (
    "pragma solidity 0.8.20;\n"
    "// Ported from https://github.com/keep-network/tbtc-v2\n"
    "contract BitcoinTx { function verifySPVProof(bytes calldata p) external {} }\n"
)


def test_a_matched_fork_does_not_suppress_the_declared_pointer():
    """The pointer lived inside the `not forks` branch, so ONE match anywhere
    deleted it. On BOB the only two matches were vendored OpenZeppelin files
    the artefact itself flagged as out of scope, and that was enough to hide
    28 self-declared upstreams — `keep-network/tbtc-v2` among them, named in
    six in-scope files."""
    fork = BASE.replace("decimals = 18;", "decimals = 6;")
    art = run_fork_delta([("src/Token.sol", fork), ("src/BitcoinTx.sol", DECLARES_TBTC)])

    assert art["forks"], "precondition: this input must match the registry"
    limitation = art.get("coverageLimitation", "")
    assert "keep-network/tbtc-v2" in limitation
    assert "Diff them by hand" in limitation


def test_declaring_the_base_that_matched_is_not_reported_as_uncovered():
    """`OpenZeppelin/openzeppelin-contracts` IS the registry, so a target that
    names it must not be told to go diff it by hand."""
    declared_oz = (
        "pragma solidity 0.8.20;\n"
        "// https://github.com/OpenZeppelin/openzeppelin-contracts\n"
        "contract Relay { function ready() external view returns (bool) {} }\n"
    )
    art = run_fork_delta([("src/Relay.sol", declared_oz)])

    assert [d["repo"] for d in art["selfDeclaredUpstreams"]] == [
        "OpenZeppelin/openzeppelin-contracts",
    ]
    assert "Diff them by hand" not in art.get("coverageLimitation", "")


def test_the_pointer_still_fires_with_no_match_at_all():
    """The #3565 behaviour this generalises from."""
    art = run_fork_delta([("src/BitcoinTx.sol", DECLARES_TBTC)])
    assert not art["forks"]
    assert "keep-network/tbtc-v2" in art.get("coverageLimitation", "")


def test_the_pointer_names_the_most_declared_upstream_first():
    """`declared` is sorted by repo name, so on BOB the five names that made
    the message were all vendored-dependency noise while `keep-network/tbtc-v2`
    — declared in six in-scope files, and the actual lead — sat at index 21."""
    noise = [
        (f"dep/N{i}.sol", f"// https://github.com/aaa-vendor{i}/pkg\n{CONTRACT}")
        for i in range(6)
    ]
    lead = [
        (f"src/Relay{i}.sol", DECLARES_TBTC) for i in range(3)
    ]
    art = run_fork_delta([*noise, *lead])
    limitation = art.get("coverageLimitation", "")
    named = limitation.split("not in the registry: ")[1].split(".")[0]
    assert named.startswith("keep-network/tbtc-v2")
