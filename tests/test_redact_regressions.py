"""Redaction leaks and their over-redaction guards.

Each leak below came back unchanged from ``redact`` (or ``redact_mapping``) and
``contains_secret`` called it clean, so the fail-closed publish gate let it
through. Each guard is the legitimate content the fix must not touch.
"""

from __future__ import annotations

import json

import pytest

from audit_core.redact import (
    contains_secret,
    redact,
    redact_mapping,
    redact_obj,
)

_KEY = "7RZ4WQK9M2XJ8PV1T6NYHB3CDF5GLA0EIU"
_WORDS = ("abandon ability able about above absent absorb abstract absurd "
          "abuse access accident").split()


# ── #1: a value is masked by its key, not only by its own shape ─────────────

def test_mapping_value_under_a_credential_key_is_masked() -> None:
    doc = {"env": {"ETHERSCAN_API_KEY": _KEY, "PASSWORD": "hunter2hunter2",
                   "MNEMONIC": " ".join(_WORDS[:6])}}
    out = redact_mapping(doc)
    assert out["env"] == dict.fromkeys(doc["env"], "[REDACTED]")
    assert not contains_secret(json.dumps(out))


def test_mapping_guards_token_addresses_and_non_strings() -> None:
    doc = {"token": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
           "explorerApiKey": True, "secretCount": 3,
           "apiKey": "short", "secretHandling": "documented in the README"}
    assert redact_obj(doc) == doc


# ── #2: the declaration exemption needs a real declaration ──────────────────

@pytest.mark.parametrize("text", [
    f"Use API_KEY={_KEY} here",
    f"FOO=Bar API_KEY={_KEY}",
    f"ETHERSCAN_API_KEY=ABCDEFGH12345678 PRIVATE_KEY={_KEY}",
])
def test_prose_or_env_before_a_credential_does_not_exempt_it(text: str) -> None:
    assert _KEY not in redact(text)
    assert contains_secret(text)


@pytest.mark.parametrize("line", [
    "        address token = abi.decode(state[0], (address));",
    "    IERC20 token = IERC20(_asset);",
    "    IERC20 token = IERC20(_asset); // the asset",
    "    address memory token = positionTokens[0];",
    "    uint256 constant password_len = 1234567890;",
])
def test_solidity_declarations_stay_exempt(line: str) -> None:
    assert redact(line) == line


# ── #3: mnemonics written as a list or an array ─────────────────────────────

@pytest.mark.parametrize("text", [
    " ".join(f"{i + 1}. {w}" for i, w in enumerate(_WORDS)),
    " ".join(f"{i + 1}) {w}" for i, w in enumerate(_WORDS)),
    json.dumps(_WORDS),
    str(_WORDS),  # single-quoted Python list
])
def test_listed_mnemonic_is_masked(text: str) -> None:
    out = redact(text)
    assert not any(w in out for w in ("abandon", "absurd", "accident")), out


def test_labelled_json_array_mnemonic_keeps_valid_json() -> None:
    doc = json.dumps({"mnemonic": _WORDS})
    out = redact(doc)
    assert json.loads(out) == {"mnemonic": ["[REDACTED]"]}


@pytest.mark.parametrize("text", [
    "1. Deploy the vault 2. Call deposit 3. Wait one block 4. Call withdraw",
    "don't call this unless the pool owner can cover every user loss here now",
    '["deposit", "withdraw", "redeem", "mint"]',
])
def test_lists_of_ordinary_words_are_untouched(text: str) -> None:
    assert redact(text) == text


# ── minor: Basic auth and an '@' inside the userinfo ────────────────────────

def test_basic_authorization_header_is_masked() -> None:
    out = redact("Authorization: Basic dXNlcjpwYXNzd29yZDEyMzQ=")
    assert out == "Authorization: Basic [REDACTED]"


def test_the_word_basic_in_prose_is_untouched() -> None:
    text = "The basic implementation omits the check."
    assert redact(text) == text


def test_userinfo_with_a_raw_at_sign_is_masked_whole() -> None:
    assert redact("https://user:p@ss@host.io/x") == "https://[REDACTED]@host.io/x"


def test_an_at_sign_in_the_query_is_not_userinfo() -> None:
    text = "https://example.com?to=alice@example.org"
    assert redact(text) == text
