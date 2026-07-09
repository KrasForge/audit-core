"""CosmWasm vulnerability taxonomy."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Category:
    id: str
    title: str
    default_severity: str
    summary: str
    references: list[str] = field(default_factory=list)


_CATEGORIES: tuple[Category, ...] = (
    Category(
        "missing-admin-auth",
        "Missing admin / authorization on execute",
        "high",
        "An execute handler performs a privileged action without checking the "
        "sender against an admin/owner.",
    ),
    Category(
        "migrate-auth",
        "migrate() authorization / unsafe migration",
        "high",
        "A migrate entry point runs without admin authorization or migrates "
        "state unsafely.",
    ),
    Category(
        "reply-reentrancy",
        "reply / sub-message reentrancy",
        "high",
        "State assumptions across sub-message reply handling can be violated by "
        "a re-entrant or interleaved message.",
    ),
    Category(
        "unbounded-iteration",
        "Unbounded iteration / gas exhaustion",
        "medium",
        "A loop over user-growable state can exhaust gas and brick the contract.",
    ),
    Category(
        "ibc-handling",
        "IBC packet replay / timeout / ack handling",
        "high",
        "An IBC entry point has replayable packets or missing timeout / ack "
        "handling.",
    ),
    Category(
        "funds-accounting",
        "Funds / BankMsg accounting error",
        "high",
        "Attached funds (info.funds) or BankMsg amounts are mishandled "
        "(over/under-payment, missing validation).",
    ),
    Category(
        "integer-overflow",
        "Integer overflow",
        "medium",
        "Unchecked arithmetic on balances/amounts (missing checked_* / Uint128 "
        "op guards).",
    ),
    Category(
        "oracle-validation",
        "Oracle / price-feed validation",
        "high",
        "An oracle price is used without a staleness / confidence check or from a "
        "single source.",
    ),
    Category(
        "precision-arithmetic",
        "Arithmetic precision / truncating cast",
        "medium",
        "A narrowing 'as u../as i..' cast on an amount silently loses precision; "
        "use a checked try_from/try_into.",
    ),
    Category(
        "access-control",
        "Access control on execute variants",
        "high",
        "An execute variant moves value or dispatches a privileged message with "
        "no info.sender authorization.",
    ),
    Category(
        "upgrade-authority",
        "Upgrade authority / state-version migration",
        "medium",
        "A migrate entry point never bumps the stored contract version "
        "(set_contract_version), leaving state unmigrated.",
    ),
    Category(
        "submsg-reply-safety",
        "Sub-message reply id safety",
        "high",
        "A SubMsg reply id is dispatched but not handled, or reply() does not "
        "dispatch on msg.id.",
    ),
    Category(
        "dos-griefing",
        "DoS / griefing via per-item work in a loop",
        "medium",
        "A storage load or cross-contract query inside a loop over caller-supplied "
        "data lets input length grief the message.",
    ),
    Category(
        "rounding-direction",
        "Rounding / precision direction",
        "medium",
        "A share/payout division has no explicit rounding direction and may round "
        "in the user's favor.",
    ),
    Category(
        "vault-share-accounting",
        "Vault / share-accounting",
        "high",
        "Shares are derived from a raw balance or without a first-deposit guard, "
        "enabling share-inflation attacks.",
    ),
    Category(
        "signature-safety",
        "Signature safety",
        "high",
        "A signature is verified with no nonce / domain binding and is therefore "
        "replayable.",
    ),
    Category(
        "token-compatibility",
        "Asset / token compatibility",
        "medium",
        "Hardcoded token decimals / power-of-ten scaling mis-values tokens with "
        "different precision.",
    ),
    Category(
        "input-validation",
        "Input validation",
        "medium",
        "An untrusted address is used via Addr::unchecked without "
        "deps.api.addr_validate.",
    ),
    Category(
        "emergency-pause",
        "Emergency pause & liveness",
        "medium",
        "A withdraw/exit path is gated on a pause flag, so a paused contract can "
        "trap user funds.",
    ),
    Category(
        "native-value-accounting",
        "Native-asset (funds) value accounting",
        "high",
        "info.funds is consumed without denom/amount reconciliation "
        "(must_pay / one_coin).",
    ),
    Category(
        "mev-ordering",
        "MEV / ordering / slippage & deadline",
        "medium",
        "A swap has no slippage bound (min_out/max_spread) or deadline and can be "
        "sandwiched.",
    ),
    Category(
        "governance-flashloan",
        "Governance / voting-power & flash-loan",
        "high",
        "Voting power is read from a spot balance with no snapshot / height "
        "binding, enabling flash-loan voting.",
    ),
    Category(
        "unchecked-address",
        "Unvalidated address (Addr::unchecked)",
        "high",
        "A user-supplied address is wrapped with Addr::unchecked instead of "
        "deps.api.addr_validate, skipping bech32 validation / normalization so a "
        "malformed or unnormalized address can be stored as an authority.",
    ),
)

CATEGORIES: dict[str, Category] = {c.id: c for c in _CATEGORIES}


def get(category_id: str) -> Category:
    return CATEGORIES[category_id]


def ids() -> list[str]:
    return [c.id for c in _CATEGORIES]
