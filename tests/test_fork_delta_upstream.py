"""Upstream resolution and noise classification for the fork delta.

Covers the two stages that turn a correct fork *identification* into a usable
review queue: fetching the base's source so a diff exists at all, and separating
the edits that carry security meaning from the migration/rename churn that
otherwise buries them.
"""

from __future__ import annotations

from audit_core.phases.p1_fingerprinting.fork_delta import (
    ForkHunk,
    _classify_replace,
    _is_consistent_rename,
    rank_hunks,
)
from audit_core.phases.p1_fingerprinting.upstream_fetch import (
    ensure_upstream,
    offline,
    preferred_ref,
)


# -- ref pinning -------------------------------------------------------------

def test_commitish_version_wins_over_default_ref():
    """A descriptor's version is the pin; defaultRef must not float past it.

    Preferring defaultRef resolved Compound to `master` — two years past the
    audited tree — which deleted the ComptrollerG5.sol the fork derives from and
    inflated every other file's delta with upstream's own later evolution.
    """
    assert preferred_ref("b9b1403", "master") == "b9b1403"
    assert preferred_ref("b9b14038612d846b83f8a009a82c38974ff2dcfe", "main") == (
        "b9b14038612d846b83f8a009a82c38974ff2dcfe"
    )


def test_non_commitish_version_falls_back_to_default_ref():
    """A release-numbered base (solmate@6) has no commit to pin to."""
    assert preferred_ref("6", "main") == "main"
    assert preferred_ref("1.0.0", "") == "1.0.0"


# -- fetch degradation -------------------------------------------------------

def test_offline_env_disables_fetching(monkeypatch):
    monkeypatch.setenv("AUDIT_CORE_OFFLINE", "1")
    assert offline() is True
    assert ensure_upstream(
        "test-base", "deadbeef", "https://example.invalid/repo.git", "deadbeef",
    ) is None


def test_missing_repo_url_never_fetches(monkeypatch):
    """A snapshot-only base carries no repo block and must not hit the network."""
    monkeypatch.delenv("AUDIT_CORE_OFFLINE", raising=False)
    assert ensure_upstream("snapshot-only", "1", "", "") is None


# -- noise classification ----------------------------------------------------

def test_revert_message_reword_is_cosmetic():
    """Code identical either side of the string literal."""
    kind = _classify_replace(
        ['require(msg.sender == admin, "only admin can unpause");'],
        ['require(msg.sender == admin, "not an admin");'],
    )
    assert kind == "cosmetic-string"


def test_import_path_rewrite_is_cosmetic():
    kind = _classify_replace(
        ['import "./Governance/Comp.sol";'], ['import "./Governance/Blo.sol";'],
    )
    assert kind == "cosmetic-string"


def test_solidity_06_migration_is_classified_as_migration():
    kind = _classify_replace(
        ["function exitMarket(address cTokenAddress) external returns (uint) {"],
        ["function exitMarket(address cTokenAddress) external override returns (uint) {"],
    )
    assert kind == "migration"


def test_pragma_bump_is_migration():
    assert _classify_replace(
        ["pragma solidity ^0.5.16;"], ["pragma solidity 0.6.12;"],
    ) == "migration"


def test_symbol_rename_is_classified_as_rename():
    kind = _classify_replace(
        ["Comp comp = Comp(getCompAddress());"],
        ["Blo blo = Blo(getCompAddress());"],
    )
    assert kind == "rename"


def test_rename_requires_a_bijection():
    """Many-to-one is a real edit, not a renaming.

    Collapsing two distinct upstream symbols onto one is exactly the kind of
    change that alters behaviour, so it must not be dismissed as churn.
    """
    assert _is_consistent_rename("a(x); b(y);", "a(z); b(z);") is False
    assert _is_consistent_rename("f(a); g(a);", "f(b); g(b);") is True


def test_removing_an_auth_check_is_not_noise():
    """The archetypal fork backdoor must survive every noise heuristic."""
    kind = _classify_replace(
        ["require(msg.sender == owner, \"not owner\");"],
        ["uint256 unused = 1;"],
    )
    assert kind == "modified-logic"


# -- ranking -----------------------------------------------------------------

def _hunk(kind: str, snippet: str) -> ForkHunk:
    return ForkHunk(file="src/A.sol", start_line=1, end_line=2,
                    kind=kind, snippet=snippet)


def test_noise_ranks_below_semantics_even_when_it_scores_higher():
    """A rename touching value/auth lines out-scores a plain semantic change.

    On the Compound fork the top-ranked hunk in the entire run was
    `Blo blo = Blo(getCompAddress())` — a pure rename — sitting above an injected
    admin setter, because it matches the value and auth risk patterns.
    """
    rename = _hunk("rename", "Blo blo = Blo(getCompAddress()); blo.transfer(user, amt);")
    semantic = _hunk("modified-logic", "function getAccountLiquidity(address a) public returns (uint) {")

    ranked = rank_hunks([rename, semantic])
    assert ranked[0].hunk.kind == "modified-logic", (
        f"noise displaced a semantic hunk: {[r.hunk.kind for r in ranked]}"
    )
    # ...and the noise is demoted, not dropped.
    assert len(ranked) == 2
    assert ranked[1].hunk.kind == "rename"
    assert ranked[1].score > ranked[0].score, (
        "the point of the ordering is that it holds even when noise scores higher"
    )


def test_noise_flag_is_exposed_on_the_artefact():
    ranked = rank_hunks([_hunk("migration", "function f() external override {}")])
    assert ranked[0].to_dict()["noise"] is True
    ranked = rank_hunks([_hunk("added", "function _setCompAddress(address c) public {}")])
    assert ranked[0].to_dict()["noise"] is False
