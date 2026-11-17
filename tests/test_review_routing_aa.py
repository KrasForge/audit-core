"""The account-abstraction lane must be routable from the fingerprint alone.

It used to be reachable only through `model:account-abstraction`, which exists
only when the typed model is configured, so an ERC-4337 target with the model
off routed only business-logic.
"""

from __future__ import annotations

from audit_core.review_routing import route_from_artifacts, signals_from_fingerprint


def _lanes(fp: dict) -> set[str]:
    return {d.lane for d in route_from_artifacts(fp)}


def test_erc4337_fingerprint_routes_the_aa_lane() -> None:
    fp = {"ercsDetected": ["ERC-4337"], "scope": {"contracts": ["Account"]}}
    assert "account-abstraction" in signals_from_fingerprint(fp)
    assert "account-abstraction" in _lanes(fp)


def test_aa_vocabulary_in_values_routes_the_lane() -> None:
    fp = {"scope": {"contracts": ["Paymaster"]},
          "actors": ["EntryPoint calls validateUserOp"]}
    assert "account-abstraction" in _lanes(fp)


def test_eip7702_is_normalised() -> None:
    assert "account-abstraction" in signals_from_fingerprint(
        {"ercsDetected": ["EIP-7702"]})


def test_plain_token_does_not_route_the_aa_lane() -> None:
    fp = {"ercsDetected": ["ERC-20"], "scope": {"contracts": ["Token"]},
          "actors": ["owner", "user account", "module registry"]}
    assert "account-abstraction" not in signals_from_fingerprint(fp)
    assert "account-abstraction" not in _lanes(fp)
