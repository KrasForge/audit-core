"""Tests for audit_core.redact — the secrets-redaction guard."""

from __future__ import annotations

from audit_core.redact import (
    contains_secret,
    redact,
    redact_obj,
    relativize_paths,
)


class TestRelativizePaths:
    def test_strips_longest_root_first(self):
        # #1967: output dir nested under repo — the most specific prefix wins.
        obj = {"a": "/repo/audit-output/p6/Exploit.t.sol",
               "b": "/repo/src/Vault.sol:10"}
        out = relativize_paths(obj, ["/repo", "/repo/audit-output"])
        assert out["a"] == "p6/Exploit.t.sol"
        assert out["b"] == "src/Vault.sol:10"

    def test_collapses_home_dir(self):
        out = relativize_paths({"p": "/home/alice/x/y.sol"}, [])
        assert out["p"] == "~/x/y.sol"

    def test_recurses_lists_and_leaves_scalars(self):
        obj = {"findings": [{"file": "/repo/src/A.sol"}], "n": 3, "ok": True}
        out = relativize_paths(obj, ["/repo"])
        assert out["findings"][0]["file"] == "src/A.sol"
        assert out["n"] == 3 and out["ok"] is True

    def test_no_absolute_paths_unchanged(self):
        obj = {"file": "src/A.sol:1", "note": "plain prose"}
        assert relativize_paths(obj, ["/repo"]) == obj
from audit_core.render import render, render_html

MASK = "[REDACTED]"

# A throwaway 64-hex value used purely as a private-key shape in tests.
PRIVKEY = "0x" + "ab12cd34" * 8  # 64 hex chars, 0x-prefixed
BARE_PRIVKEY = "de" * 32  # 64 hex chars, no prefix
EVM_ADDRESS = "0x" + "1234567890" * 4  # 40 hex chars — an address, NOT a secret
SELECTOR = "0xa9059cbb"  # 4-byte function selector — NOT a secret
MNEMONIC = (
    "legal winner thank year wave sausage worth useful legal winner thank yellow"
)


# ---------------------------------------------------------------------------
# Things that MUST be masked
# ---------------------------------------------------------------------------

class TestMasksSecrets:
    def test_hex_private_key_prefixed(self):
        out = redact(f"deployer key {PRIVKEY} used for fork")
        assert PRIVKEY not in out
        assert MASK in out

    def test_hex_private_key_bare(self):
        out = redact(f"privateKey {BARE_PRIVKEY}")
        assert BARE_PRIVKEY not in out
        assert MASK in out

    def test_mnemonic_masked(self):
        out = redact(f"seed: {MNEMONIC}")
        assert "sausage" not in out
        assert MASK in out

    def test_twentyfour_word_mnemonic_masked(self):
        words = ("abandon " * 23 + "art").strip()
        out = redact(words)
        assert out == MASK

    def test_apikey_in_rpc_url_infura(self):
        url = "https://mainnet.infura.io/v3/9aa3d95b3bc440fa88ea12eaa4456161"
        out = redact(f"rpc = {url}")
        assert "9aa3d95b3bc440fa88ea12eaa4456161" not in out
        assert "https://mainnet.infura.io/v3/" in out  # host/path kept
        assert MASK in out

    def test_apikey_query_param(self):
        out = redact("https://rpc.example.com/eth?apikey=sk_live_abcdef123456")
        assert "sk_live_abcdef123456" not in out
        assert MASK in out

    def test_bearer_token_masked(self):
        out = redact("Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6")
        assert "eyJhbGciOiJIUzI1NiIsInR5cCI6" not in out
        assert MASK in out

    def test_env_style_secret_assignment(self):
        out = redact("ETHERSCAN_API_KEY=ABCD1234EFGH5678IJKL")
        assert "ABCD1234EFGH5678IJKL" not in out
        assert MASK in out

    def test_aws_access_key(self):
        out = redact("aws id AKIAIOSFODNN7EXAMPLE here")
        assert "AKIAIOSFODNN7EXAMPLE" not in out
        assert MASK in out

    def test_basic_auth_userinfo_in_url_masked(self):
        # A private RPC endpoint routinely carries the key as basic-auth userinfo;
        # the whole credential is masked and the scheme/host kept. Before the fix
        # nothing matched, so contains_secret() also reported the leak clean.
        out = redact("rpc https://admin:SuperSecretPass123@rpc.example.com/mainnet")
        assert "SuperSecretPass123" not in out
        assert "admin" not in out
        assert "rpc.example.com/mainnet" in out
        assert MASK in out
        assert not contains_secret(out)

    def test_key_as_username_userinfo_masked(self):
        out = redact("wss://KEYASUSERabc123456@node.example.com/rpc")
        assert "KEYASUSERabc123456" not in out
        assert "node.example.com/rpc" in out
        assert MASK in out

    def test_access_key_assignment_masked(self):
        # `access_key` / `access-key` carries no `secret` stem and is neither
        # `app_key` nor `access_token`, so it slipped through before.
        for text in ("?access_key=ABCD1234EFGH5678IJKL",
                     "access-key: ABCD1234EFGH5678IJKL"):
            out = redact(text)
            assert "ABCD1234EFGH5678IJKL" not in out, text
            assert MASK in out, text

    def test_pem_private_key_block(self):
        pem = (
            "-----BEGIN EC PRIVATE KEY-----\n"
            "MHcCAQEEIABCDEF012345\n"
            "-----END EC PRIVATE KEY-----"
        )
        out = redact(f"key follows\n{pem}\ndone")
        assert "MHcCAQEEIABCDEF012345" not in out
        assert MASK in out

    def test_secret_in_json_key_value_form(self):
        # The JSON `"key": "value"` shape — the key's closing quote sits before
        # the separator. Every audit-output artifact is JSON, so this is the
        # framework's primary exposure shape.
        for blob, secret in [
            ('{"api_key": "sk_live_abcdefgh12345678"}', "sk_live_abcdefgh12345678"),
            ('{"password": "hunter2superlong"}', "hunter2superlong"),
            ('{"access_token": "ghs_aaaaaaaaaaaaaaaaaaaa"}', "ghs_aaaaaaaaaaaaaaaaaaaa"),
        ]:
            out = redact(blob)
            assert secret not in out, blob
            assert MASK in out, blob

    def test_mnemonic_masked_when_adjacent_to_prose(self):
        # A valid BIP-39 phrase abutting ordinary short words used to slip
        # through the exact-word-count gate; it must now be masked.
        out = redact(f"recovery {MNEMONIC} here")
        assert "sausage" not in out
        assert MASK in out
        assert out.startswith("recovery ") and out.endswith(" here")

    def test_apikey_in_rpc_url_quiknode(self):
        url = "https://green-cold-water.quiknode.pro/9f8e7d6c5b4a39281706abcd/"
        out = redact(f"rpc = {url}")
        assert "9f8e7d6c5b4a39281706abcd" not in out
        assert "quiknode.pro" in out  # host kept
        assert MASK in out

    def test_apikey_in_rpc_url_ankr(self):
        url = "https://rpc.ankr.com/eth/0f8e1c2d3b4a5968770a1b2c3d4e5f60718293a4"
        out = redact(url)
        assert "0f8e1c2d3b4a5968770a1b2c3d4e5f60718293a4" not in out
        assert "rpc.ankr.com/eth/" in out  # host + chain kept
        assert MASK in out

    def test_apikey_in_rpc_url_tenderly_gateway(self):
        # Tenderly Web3 Gateway carries the access key as the path segment after
        # <network>.gateway.tenderly.co/ — no /vN/ segment, so it needs the
        # provider-host allowlist to be masked.
        url = "https://mainnet.gateway.tenderly.co/a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
        out = redact(f"rpc = {url}")
        assert "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6" not in out
        assert "gateway.tenderly.co" in out  # host kept
        assert MASK in out

    def test_apikey_in_wss_rpc_url_infura(self):
        # WebSocket RPC endpoints carry the same embedded key as their https
        # twin; the monitoring/dynamic phases subscribe over wss, so the wss
        # scheme (and its extra /ws path segment) must be masked too.
        url = "wss://mainnet.infura.io/ws/v3/9aa3d95b3bc440fa88ea12eaa4456161"
        out = redact(f"ws = {url}")
        assert "9aa3d95b3bc440fa88ea12eaa4456161" not in out
        assert "wss://mainnet.infura.io/ws/v3/" in out  # host/path kept
        assert MASK in out

    def test_apikey_in_wss_rpc_url_alchemy(self):
        url = "wss://eth-mainnet.g.alchemy.com/v2/AbCdEf0123456789KEYKEYKEY"
        out = redact(f"ws = {url}")
        assert "AbCdEf0123456789KEYKEYKEY" not in out
        assert MASK in out

    def test_apikey_in_ws_rpc_url_quiknode_provider_host(self):
        # Provider-host rule (no /vN/ segment) must also fire on ws/wss.
        url = "wss://green-cold-water.quiknode.pro/9f8e7d6c5b4a39281706abcd/"
        out = redact(f"ws = {url}")
        assert "9f8e7d6c5b4a39281706abcd" not in out
        assert "quiknode.pro" in out  # host kept
        assert MASK in out

    def test_slack_bot_token(self):
        out = redact("SLACK_BOT_TOKEN=xoxb-2401581234567-2402043215399-AbCdEfGhIjKlMnOpQr")
        assert "xoxb-2401581234567-2402043215399-AbCdEfGhIjKlMnOpQr" not in out
        assert MASK in out

    def test_slack_app_token(self):
        out = redact("token xapp-1-A01B2C3D4E5-1234567890123-abcdef0123456789 configured")
        assert "xapp-1-A01B2C3D4E5-1234567890123-abcdef0123456789" not in out
        assert MASK in out

    def test_slack_incoming_webhook_url(self):
        url = "https://hooks.slack.com/services/T00000000/B11111111/AbCdEf0123456789XyZabcd"
        out = redact(f'"alert_webhook": "{url}"')
        assert "T00000000/B11111111/AbCdEf0123456789XyZabcd" not in out
        assert "hooks.slack.com/services/" in out  # host/path kept
        assert MASK in out

    def test_discord_webhook_url(self):
        url = (
            "https://discord.com/api/webhooks/123456789012345678/"
            "AbCdEf-gh_ijKLmnOpQrStUvWxYz0123456789ABCDEF"
        )
        out = redact(f"POST {url}")
        assert "AbCdEf-gh_ijKLmnOpQrStUvWxYz0123456789ABCDEF" not in out
        assert "discord.com/api/webhooks/" in out  # host kept
        assert MASK in out

    def test_certora_prover_anonymous_key(self):
        """A Certora job URL's ``anonymousKey`` is a bearer credential.

        It read as an ordinary parameter to every rule: the generic
        ``key=value`` rule fires only on a listed stem (``api_key``,
        ``access_key``, bare ``token``, ...) and ``anonymousKey`` is none of
        them, so ``contains_secret`` called the string clean and a fail-closed
        publish gate passed it through. Phase 5 inlines this URL verbatim into
        ``test-results.json`` for every Certora run, and anyone holding it can
        read that job's sources, spec and counterexamples.
        """
        token = "abcd1234ABCD5678efgh9012IJKL3456mnop7890"
        url = (
            "https://prover.certora.com/output/7039446/"
            f"7e94ac770ff240b8a6edfda1ea5608ac?anonymousKey={token}"
        )
        out = redact(url)
        assert token not in out
        assert MASK in out
        assert contains_secret(url)
        # Structure kept, so a report can still cite the job.
        assert "prover.certora.com/output/7039446/" in out
        assert "anonymousKey=" in out

    def test_certora_anonymous_key_masked_inside_code_block(self):
        """The rule is not the ``key=value`` heuristic, which fences suppress.

        A report quotes an artefact's JSON inside a fenced block, which is
        exactly where the assignment heuristic is turned off — so a rule that
        relied on it would leak the token in the deliverable while masking it
        in prose.
        """
        token = "abcd1234ABCD5678efgh9012IJKL3456mnop7890"
        text = (
            "```json\n"
            '  "job": "https://prover.certora.com/output/1/2'
            f'?anonymousKey={token}"\n'
            "```"
        )
        out = redact(text)
        assert token not in out
        assert MASK in out

    def test_certora_anonymous_key_json_field(self):
        # The same credential as a JSON field, the shape Certora's own job
        # cache uses; the closing quote survives so the JSON stays parseable.
        token = "0123456789abcdef0123456789abcdef01234567"
        out = redact(f'  "anonymousKey": "{token}",')
        assert token not in out
        assert MASK in out
        assert out.endswith('",')

    def test_short_anonymous_key_value_untouched(self):
        # The rule needs a 16+ char opaque token: a boolean or a short flag
        # named `anonymousKey` is not a credential.
        for text in ("anonymousKey=true", "anonymous_key: none"):
            assert redact(text) == text, text

    def test_google_api_key(self):
        key = "AIza" + "0aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uVwX"  # AIza + 35 = 39 total
        assert len(key) == 39
        out = redact(f"GOOGLE_MAPS_KEY={key}")
        assert key not in out
        assert MASK in out

    def test_jwt_masked(self):
        jwt = (
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0."
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c"
        )
        out = redact(f"Authorization={jwt}")
        assert jwt not in out
        assert MASK in out

    def test_telegram_bot_token(self):
        out = redact("TELEGRAM_TOKEN=123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw0")
        assert "AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw0" not in out
        assert MASK in out

    def test_stripe_secret_keys(self):
        for secret in ("sk_live_51H8xk2eZvKYlo2CabcdEFGH1234", "rk_test_abcdEFGH1234567890xyz"):
            out = redact(f"key={secret}")
            assert secret not in out
            assert MASK in out

    def test_openai_keys(self):
        for secret in (
            "sk-proj-abcDEF123456_ghiJKL-789mnoPQR20chars",
            "sk-abcDEF1234567890ghiJKL1234567890mnoPQR12345678",
        ):
            out = redact(f"OPENAI_API_KEY={secret}")
            assert secret not in out
            assert MASK in out

    def test_app_key_env_assignment(self):
        # *_APP_KEY (e.g. GOPLUS_APP_KEY) must mask; the 16-hex value is too
        # short for the bare-private-key rule, so only the key=value rule covers
        # it. Its APP_SECRET sibling is already covered by the `secret` term.
        out = redact("GOPLUS_APP_KEY=abcdef1234567890")
        assert "abcdef1234567890" not in out
        assert MASK in out
        out2 = redact("GOPLUS_APP_SECRET=supersecretvalue")
        assert "supersecretvalue" not in out2
        assert MASK in out2

    def test_app_key_json_form(self):
        out = redact('{"app_key": "s3cr3tappvalue123"}')
        assert "s3cr3tappvalue123" not in out
        assert MASK in out

    # -- regression tests: confirmed leaks the guard previously missed --------

    def test_mnemonic_capitalized_is_masked(self):
        # A capitalised first word (sentence start / labeled value) must not let a
        # seed phrase slip past the (previously lowercase-only) word gate.
        phrase = (
            "Legal winner thank year wave sausage worth useful "
            "legal winner thank yellow"
        )
        out = redact(f"recovery: {phrase}")
        assert "sausage" not in out
        assert MASK in out
        assert contains_secret(phrase)  # fail-closed gate must agree

    def test_mnemonic_comma_separated_is_masked(self):
        phrase = (
            "legal, winner, thank, year, wave, sausage, worth, useful, "
            "legal, winner, thank, yellow"
        )
        out = redact(phrase)
        assert "sausage" not in out
        assert MASK in out
        assert contains_secret(phrase)

    def test_mnemonic_labeled_value_masks_whole_phrase(self):
        # A labeled `mnemonic="..."` value spans spaces; the whole phrase must be
        # masked, not truncated to its first word by the generic key=value rule.
        blob = (
            'mnemonic="Legal winner thank year wave sausage worth useful '
            'legal winner thank yellow"'
        )
        out = redact(blob)
        assert "winner" not in out and "yellow" not in out
        assert out == 'mnemonic="[REDACTED]"'
        assert contains_secret(blob)

    def test_seed_phrase_unquoted_label_masked(self):
        blob = (
            "seed phrase: legal winner thank year wave sausage worth useful "
            "legal winner thank yellow"
        )
        out = redact(blob)
        assert "sausage" not in out
        assert MASK in out

    def test_rpc_key_multi_segment_blockpi(self):
        # BlockPI is allow-listed yet serves the key two segments deep
        # (/v1/rpc/<key>); the single-segment host rule leaked it.
        url = "https://ethereum.blockpi.network/v1/rpc/a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
        out = redact(f"rpc = {url}")
        assert "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6" not in out
        assert "blockpi.network/v1/rpc/" in out  # host/path kept
        assert MASK in out

    def test_rpc_key_pokt_lb_segment(self):
        url = "https://eth-mainnet.gateway.pokt.network/v1/lb/deadbeefdeadbeefdeadbeef"
        out = redact(url)
        assert "deadbeefdeadbeefdeadbeef" not in out
        assert "pokt.network" in out
        assert MASK in out

    def test_rpc_key_drpc_dkey_query(self):
        url = (
            "https://lb.drpc.org/ogrpc?network=ethereum&"
            "dkey=abcdef123456abcdef123456abcdef12"
        )
        out = redact(url)
        assert "abcdef123456abcdef123456abcdef12" not in out
        assert MASK in out

    def test_aws_secret_access_key_env(self):
        # SECRET_ACCESS_KEY puts the separator several words past `secret`; the
        # old `secret[_-]?key` term only spanned one `_`, so the value leaked.
        out = redact("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
        assert "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" not in out
        assert MASK in out

    def test_hex_private_key_uppercase_0x_prefix(self):
        key = "0X" + "ab12cd34" * 8  # uppercase 0X + 64 hex chars
        out = redact(f"pk={key}")
        assert key not in out
        assert MASK in out


# ---------------------------------------------------------------------------
# Things that MUST NOT be masked (guard against over-redaction)
# ---------------------------------------------------------------------------

class TestLeavesNormalContentIntact:
    def test_evm_address_untouched(self):
        text = f"The vault at {EVM_ADDRESS} holds funds."
        assert redact(text) == text

    def test_function_selector_untouched(self):
        text = f"transfer selector is {SELECTOR}"
        assert redact(text) == text

    def test_short_hex_literal_untouched(self):
        text = "constant MASK = 0xdeadbeef; uint256 x = 0x1f;"
        assert redact(text) == text

    def test_ordinary_prose_untouched(self):
        text = (
            "The withdraw function transfers the requested amount to the "
            "caller after checking the balance and updating the ledger state."
        )
        assert redact(text) == text

    def test_short_token_assignment_untouched(self):
        # `token=DAI` is ordinary content, not a credential.
        assert redact("swap token=DAI for token=WETH") == "swap token=DAI for token=WETH"

    def test_empty_and_non_string(self):
        assert redact("") == ""
        assert redact(None) is None  # type: ignore[arg-type]

    def test_long_run_of_non_wordlist_words_untouched(self):
        # 12+ ordinary short words that are NOT BIP-39 entries: the old exact
        # word-count gate masked any such run; the wordlist check must not.
        text = (
            "caller after checking updating ledger withdraw function caller "
            "after checking updating ledger withdraw function"
        )
        assert redact(text) == text

    def test_short_xox_word_untouched(self):
        # `xoxo` and other short words with an xox prefix are not Slack tokens
        # (no `xox?-` + long token shape); ordinary prose must survive.
        text = "the xoxo variable and box-office totals stay intact"
        assert redact(text) == text

    def test_eyj_identifier_untouched(self):
        # A single base64-ish identifier is not a JWT — the rule needs three
        # dot-separated segments with a double `eyJ` header/payload.
        text = "const eyJson = parseConfig(); // decode helper"
        assert redact(text) == text

    def test_non_provider_webhook_url_untouched(self):
        # A `/api/webhooks/` path on an ordinary host (not Slack/Discord) is not
        # a credential; the alerting-webhook rule is host-scoped.
        text = "POST https://api.example.com/api/webhooks/notify/user"
        assert redact(text) == text

    def test_non_provider_websocket_url_untouched(self):
        # A wss:// URL to an ordinary host with no /vN/ segment and no known
        # provider host is not a credential; broadening the scheme must not
        # broaden what counts as a secret URL.
        text = "relay wss://relay.example.com/ws/subscribe/room1234channel"
        assert redact(text) == text

    def test_url_without_userinfo_untouched(self):
        # The userinfo rule needs `user:...@` in the authority (before the path);
        # an ordinary URL, or an `@` that sits later in the path, is not a
        # credential and must be left intact.
        for text in (
            "https://api.example.com/api/webhooks/notify/user",
            "see https://github.com/acme/repo/blob/main/A@B.sol here",
        ):
            assert redact(text) == text, text

    def test_sk_prefixed_prose_and_names_untouched(self):
        # `sk-`/`sk_` prefixes on ordinary words (risk-free, desk-side, a k8s
        # service name, a publishable Stripe pk_) are not secrets: the OpenAI
        # rule needs 40+ alnum or a proj-/svcacct-/admin- infix, Stripe needs
        # sk_/rk_ + live/test.
        for text in (
            "the risk-free rate and desk-side notes",
            "deploy sk-frontend-service to prod",
            "publishable pk_live_51H8xk2eZvKYlo2Cabcd is safe to expose",
        ):
            assert redact(text) == text, text

    def test_short_id_colon_number_untouched(self):
        # A short `<digits>:<n>` (block:index, ts:offset) is not a Telegram
        # token — that needs a 35-char url-safe secret after the colon.
        assert redact("block 12345678:42 offset") == "block 12345678:42 offset"

    def test_commit_sha_in_non_provider_url_untouched(self):
        # A 40-hex commit SHA in a GitHub URL is not a secret and the RPC-host
        # rule is scoped to provider hosts, so it must be left intact.
        text = (
            "see https://github.com/acme/repo/commit/"
            "0123456789abcdef0123456789abcdef01234567"
        )
        assert redact(text) == text

    def test_token_identifier_assignments_untouched(self):
        # `token` carries no suffix in the key=value rule, so tokenId / tokenURI /
        # tokenAddress (ubiquitous in Solidity/audit content) are not credentials.
        for text in (
            "uint256 tokenId = 12345678;",
            'string tokenURI = "ipfs://Qmabcdef123456";',
            "tokenAddress = registry.lookup(collectionId);",
        ):
            assert redact(text) == text, text

    def test_titlecase_prose_not_masked_as_mnemonic(self):
        # Broadening the mnemonic word gate to accept capitals must not mask an
        # ordinary Title-cased sentence whose words are not all BIP-39 entries.
        text = "The Vault Contract Transfers The Requested Amount To The Caller Today"
        assert redact(text) == text


# ---------------------------------------------------------------------------
# redact_obj recursion
# ---------------------------------------------------------------------------

class TestRedactObj:
    def test_recurses_dict_and_list(self):
        obj = {
            "rpc": f"https://mainnet.infura.io/v3/{'a' * 32}",
            "nested": {"key": PRIVKEY},
            "list": ["ok", f"Bearer {'x' * 20}"],
            "count": 7,
            "flag": True,
        }
        out = redact_obj(obj)
        assert MASK in out["nested"]["key"]
        assert MASK in out["list"][1]
        assert out["list"][0] == "ok"
        assert out["count"] == 7  # non-strings untouched
        assert out["flag"] is True
        assert PRIVKEY not in out["nested"]["key"]

    def test_preserves_tuple_and_keys(self):
        out = redact_obj({"apikey": (PRIVKEY, "plain")})
        assert isinstance(out["apikey"], tuple)
        assert MASK in out["apikey"][0]
        assert "apikey" in out  # keys preserved verbatim

    def test_contains_secret_gate(self):
        assert contains_secret(f"key {PRIVKEY}")
        assert not contains_secret(f"address {EVM_ADDRESS}")


class TestBip39Wordlist:
    def test_vendored_list_is_canonical(self):
        from audit_core._bip39 import BIP39_WORDS

        assert len(BIP39_WORDS) == 2048
        # Anchors of the canonical ordering + a mid-list word.
        for w in ("abandon", "zoo", "language", "sausage"):
            assert w in BIP39_WORDS
        # Common prose words that are deliberately NOT in the wordlist.
        for w in ("the", "caller", "checking"):
            assert w not in BIP39_WORDS


# ---------------------------------------------------------------------------
# The render path redacts
# ---------------------------------------------------------------------------

class TestRenderPathRedacts:
    def test_markdown_render_redacts(self):
        data = {
            "target": {"repository": "acme", "commit": "abc"},
            "notes": f"fork RPC https://mainnet.infura.io/v3/{'b' * 32}",
        }
        md = render("scope.json", data)
        assert "b" * 32 not in md
        assert MASK in md

    def test_html_report_redacts_poc_key(self):
        report = {
            "meta": {"scope": "Vault"},
            "findings": [
                {
                    "id": "C-01",
                    "title": "Leaked key in PoC",
                    "severity": "Critical",
                    "poc": f"uint256 pk = {PRIVKEY};",
                }
            ],
        }
        html = render_html("report.json", report)
        assert PRIVKEY not in html
        assert MASK in html


class TestNamespaceLabelIsNotACredential:
    """#3452 — `assume_guarantee` emits `token::<dimension>` for every ERC20
    trust dimension, and the credential rule masked all of them."""

    def test_the_double_colon_form_survives(self):
        assert redact("token::feeOnTransfer") == "token::feeOnTransfer"
        assert redact("token::rebasing") == "token::rebasing"

    def test_it_survives_inside_a_table_cell(self):
        row = "| RTA-002 | token::feeOnTransfer | bondForRebalance assumes ... |"
        assert redact(row) == row

    def test_a_real_credential_is_still_masked(self):
        assert "[REDACTED]" in redact("token=ghp_abcdefghijklmnopqrst")
        assert "[REDACTED]" in redact("api_key: sk-abcdefghijklmnop")


class TestABytes32ConstantIsNotAPrivateKey:
    """#3500 — a `bytes32` literal and a private key are the same shape, so the
    64-hex rule masked all four EIP-712 typehash constants in `skeleton.md`,
    which is documented as the thing to read INSTEAD of the source. The type
    string they are the keccak of was rendered in full beside them; only the
    value that can be checked against it was removed. One of them was wrong."""

    CANONICAL = ("0x6e71edae12b1b97f4d1f60370fef10105fa2faae0126114a169c64845d"
                 "6126c9")
    KEY = ("0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f3623"
           "18")

    def test_the_typehash_survives_verbatim(self):
        src = f"  bytes32 constant internal PERMIT_TYPEHASH = {self.CANONICAL};"
        assert self.CANONICAL in redact(src)

    def test_every_modifier_order_is_accepted(self):
        for lhs in (
            "bytes32 constant internal X",
            "bytes32 internal constant X",
            "bytes32 public constant X",
            "bytes32 private constant DOMAIN_TYPEHASH",
            "bytes32 public immutable DOMAIN_SEPARATOR",
        ):
            assert self.CANONICAL in redact(f"    {lhs} = {self.CANONICAL};"), lhs

    def test_a_value_on_the_next_line_survives(self):
        src = f"  bytes32 constant ORDER_TYPEHASH =\n      {self.CANONICAL};\n"
        assert self.CANONICAL in redact(src)

    def test_a_bare_64_hex_value_is_still_masked(self):
        # The general rule is right for RPC dumps, env captures and PoC scratch.
        assert "[REDACTED]" in redact(f"PRIVATE_KEY={self.KEY}")
        assert "[REDACTED]" in redact(f'{{"result": "{self.KEY}"}}')
        assert "[REDACTED]" in redact(f"deployer key: {self.KEY}")

    def test_a_non_constant_bytes32_is_still_masked(self):
        # A mutable storage slot is not a compile-time commitment, so it gets no
        # exemption: the syntactic position is the whole justification.
        assert "[REDACTED]" in redact(f"  bytes32 slot = {self.KEY};")

    def test_a_key_after_an_unrelated_constant_is_still_masked(self):
        # The lookback is bounded and anchored at the `=`, so an earlier
        # declaration elsewhere in the file does not launder a later secret.
        src = (
            f"  bytes32 constant X = {self.CANONICAL};\n"
            f"  // deploy with {self.KEY}\n"
        )
        out = str(redact(src))
        assert self.CANONICAL in out
        assert self.KEY not in out

    def test_the_skeleton_render_keeps_the_constant(self):
        from audit_core.render import render

        data = {
            "totals": {"files": 1, "skeletonLines": 4, "originalLines": 40,
                       "reductionPct": 90},
            "skeleton": (
                "contract Hash {\n"
                "  // Permit(address owner,address spender,uint256 value,"
                "uint256 nonce,uint256 deadline)\n"
                f"  bytes32 constant internal PERMIT_TYPEHASH = {self.CANONICAL};\n"
                "}\n"
            ),
        }
        out = render("skeleton.json", data)
        assert self.CANONICAL in out


class TestALabelledDigestIsNotAKey:
    """#3676 — the audit's own `sha256:` content pin is the one string that
    says WHICH BYTES were audited, and it came out `[REDACTED]`. Third
    instance of the class after #3537 (typehashes) and #3452 (`token::`):
    a public value in narrative text, where neither the provenance escape (it
    is a hash OF the source, so never IN the source) nor the syntactic one
    (prose has no declaration) can reach.
    """

    PIN = "ab" * 32

    def test_a_labelled_content_pin_survives(self):
        text = f"Audited content pin: sha256:{self.PIN} for DelegatedStaking.sol"
        assert str(redact(text)) == text

    def test_the_other_standard_labels_too(self):
        for label in ("sha-256:", "SHA256 ", "digest: ", "commit ",
                      "blake2b-256:", "checksum=", "content-pin: "):
            text = f"pinned at {label}{self.PIN}"
            assert str(redact(text)) == text, label

    def test_a_bare_64_hex_value_still_masks(self):
        # The important half: the fix must not widen the private-key rule.
        assert str(redact("0x" + self.PIN)) == "[REDACTED]"
        assert str(redact(f"the key is {self.PIN}")) == "the key is [REDACTED]"

    def test_the_label_has_to_be_adjacent(self):
        # A key that merely follows a paragraph mentioning sha256 is a key.
        text = (f"We record a sha256 digest of every input file. The operator "
                f"key is {self.PIN}.")
        assert "[REDACTED]" in str(redact(text))
        assert self.PIN not in str(redact(text))


class TestALabelledOnChainReferenceIsNotAKey:
    """#3697 — mainnet tx hashes cited as a Critical's evidence came out
    `[REDACTED]` in `triaged-findings.md`, with the literal text `(tx `
    immediately before each one.

    Fourth instance of the #3537 / #3452 / #3676 class. The finding was graded
    against a bounty row whose basis clause is "financial loss IN LIVE
    SYSTEMS", and the pair of hashes showing a settlement paid twice was the
    only thing that satisfied it, so masking them downgraded a demonstrated
    loss to a theoretical one.
    """

    # Real hashes from the run that reported this, kept verbatim: they are the
    # exact strings the guard deleted.
    TX_A = "0x1db18c30106ebe6e0a3bcbe034131211aa989de8aea3d1bd765585b8cfb13760"
    TX_B = "0x51c63b11eee2bc29829667d67e5e4caeeadc402e0bc10f6b4522bac27cafa2a2"
    KEY = "ab" * 32

    def test_the_reported_prose_survives_verbatim(self):
        text = (f"paid 0.10023456 WBT twice, byte-identical in amount and "
                f"recipient, 74 seconds apart (tx {self.TX_A} and {self.TX_B}).")
        assert str(redact(text)) == text

    def test_both_halves_of_a_pair_survive(self):
        # The conjunction case specifically: without the list continuation the
        # second hash has no label before it and exactly half the evidence
        # unmasks.
        for joiner in (" and ", ", ", " & ", "/"):
            text = f"tx {self.TX_A}{joiner}{self.TX_B}"
            assert str(redact(text)) == text, joiner

    def test_the_other_reference_labels_too(self):
        for label in ("tx: ", "txn ", "txid=", "txHash: ", "tx_hash ",
                      "transaction ", "transaction hash: ", "block hash ",
                      "blockhash "):
            text = f"observed at {label}{self.TX_A}"
            assert str(redact(text)) == text, label

    def test_a_hash_inside_a_markdown_code_span_survives(self):
        # The p8 phrasing. Report prose wraps a hash in a code span, so the
        # character adjacent to the value is a backtick and the label is one
        # token further out. The p7 phrasing `(tx 0x...` was fixed first and
        # this one stayed masked in report.json / report.md / the per-finding
        # Immunefi write-up -- the same defect in the artefact a client reads.
        text = (f"The two settlements are transactions `{self.TX_A}` (block "
                f"41922959, block timestamp 1774902736) and `{self.TX_B}` "
                f"(block 41922996, block timestamp 1774902810).")
        assert str(redact(text)) == text

    def test_a_delimiter_is_not_a_label(self):
        # The delimiters admit punctuation only, so they cannot carry an
        # escape on their own: a quoted key with no label still masks.
        for text in (f"`0x{self.KEY}`", f'"0x{self.KEY}"',
                     f"the operator key `0x{self.KEY}` was rotated"):
            assert self.KEY not in str(redact(text)), text

    def test_a_bare_64_hex_value_still_masks(self):
        # The important half: the fix must not widen the private-key rule. A
        # tx hash and a private key are the same shape, so nothing UNLABELLED
        # may unmask.
        assert str(redact("0x" + self.KEY)) == "[REDACTED]"
        assert str(redact(f"the key is {self.KEY}")) == "the key is [REDACTED]"
        assert str(redact(f"0x{self.KEY}\n0x{self.KEY}")) == "[REDACTED]\n[REDACTED]"

    def test_the_label_has_to_be_adjacent(self):
        # A key that merely follows prose about transactions is a key.
        text = (f"We index every transaction by hash. The operator key is "
                f"0x{self.KEY}.")
        assert self.KEY not in str(redact(text))

    def test_a_key_under_a_tx_shaped_label_still_masks(self):
        # `tx` has to be the whole token immediately before the value, so a
        # credential whose name merely starts with it is untouched by the
        # escape.
        for text in (f"deployer tx key: 0x{self.KEY}",
                     f"TX_SIGNER_KEY=0x{self.KEY}",
                     f"txkey 0x{self.KEY}",
                     f"the tx failed and the key 0x{self.KEY} leaked"):
            assert self.KEY not in str(redact(text)), text

    def test_a_key_after_a_conjunction_in_prose_still_masks(self):
        # The list continuation is anchored: only 64-hex values and separators
        # may sit between the label and the value. Ordinary words break it.
        text = f"the tx reverted and the operator key 0x{self.KEY} rotated"
        assert self.KEY not in str(redact(text))


class TestBareTokenBeforeANumericValueIsAMeasurement:
    """The credential-value rule masked ``payment token: <wei amount>``.

    A bare ``token`` is a credential keyword (``token: <opaque secret>`` in a
    config still masks — see ``test_a_bare_token_assignment_in_config_is_still
    _masked``), but "token" is also the DeFi word for an ERC-20, and a wei
    measurement right after it (``payment token: 4800000000000000``) has the same
    ``token<sep><value>`` shape. A purely NUMERIC value carries no entropy and
    cannot be a credential, so the replacer exempts a digits-and-separators value
    after a bare ``token`` — and ONLY there. (bare-token ``payment token: <wei>``
    regression)
    """

    WEI = "4800000000000000"

    def test_payment_token_wei_survives(self):
        # The reported symptom, verbatim: a wei amount must not be masked.
        assert str(redact(f"payment token: {self.WEI}")) == f"payment token: {self.WEI}"

    def test_bare_token_before_a_number_survives(self):
        for text in (
            f"the token: {self.WEI}",
            "TCGV token count: 5632000000000000000000",  # 'token' not adjacent to ':'
            "reward token = 1000000000000000000",
            "token: 1_000_000_000_000",  # numeric literal with separators
        ):
            assert str(redact(text)) == text, text

    def test_a_bare_token_before_an_OPAQUE_value_still_masks(self):
        # The exemption is numeric-only: a config credential must still be caught.
        for text, secret in (
            ("token: s3cr3t-value-here", "s3cr3t-value-here"),
            ("token=ghp_abcdefghijklmnopqrstuvwx", "ghp_abcdefghijklmnopqrstuvwx"),
        ):
            out = str(redact(text))
            assert "[REDACTED]" in out, text
            assert secret not in out, text

    def test_a_qualified_secret_with_a_numeric_value_still_masks(self):
        # The numeric exemption is scoped to the bare ``token`` keyword only.
        for text, secret in (
            ("password: 483920184756", "483920184756"),
            ("auth_token = 998877665544", "998877665544"),
        ):
            out = str(redact(text))
            assert "[REDACTED]" in out, text
            assert secret not in out, text

    def test_the_real_secret_shapes_are_untouched(self):
        privkey = "ab" * 32
        checks = (
            ("bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "eyJhbGci"),
            (f"the key is {privkey}", privkey),
            ("rpc https://mainnet.infura.io/v3/0123456789abcdef0123", "0123456789abcdef0123"),
        )
        for text, secret in checks:
            out = str(redact(text))
            assert "[REDACTED]" in out, text
            assert secret not in out, text


class TestBareTokenBeforeAnIdentifierIsAName:
    """The credential-value rule masked ``"token": "depositToken"``.

    Third leg of the same false positive: a bare ``token`` keyword in front of
    a Solidity DECLARATION was exempted by ``_DECL_TYPE_RE`` (#3274) and in
    front of a wei MEASUREMENT by the numeric exemption, but in front of an
    ordinary identifier it still masked. The p8 approvals table records
    ``{"token": "depositToken", "spender": "address(venoStorm)"}`` — metadata
    naming which ERC-20 state variable a low-risk-approval finding is about —
    and the guard destroyed it, leaving a finding that cannot say what it is
    about. The exemption is word-structure-based, so an opaque credential of
    the same character class still masks. (Veno/Fulcrom p8 disclosure gate)
    """

    APPROVAL_ROW = '"token": "depositToken",'

    def test_the_reported_row_survives(self):
        assert str(redact(self.APPROVAL_ROW)) == self.APPROVAL_ROW
        assert contains_secret(self.APPROVAL_ROW) is False

    def test_bare_token_before_an_identifier_survives(self):
        for text in (
            '"token": "depositToken",',
            "token: stakingToken",
            "token = venoStorm",
            'token: "IERC20Token"',
            "token: _depositToken",
            "token: DEPOSIT_TOKEN",
            "token: lpToken0",
        ):
            assert str(redact(text)) == text, text

    def test_a_bare_token_before_an_OPAQUE_value_still_masks(self):
        # The exemption reads word structure, not the character class: these are
        # the same [A-Za-z0-9_] alphabet and must still be caught.
        for text, secret in (
            ('"token": "sk_live_abc123XYZ789secretvalue"', "sk_live_abc123XYZ789secretvalue"),
            ('"token": "abc123XYZ789secretvalue"', "abc123XYZ789secretvalue"),
            ("token: dGhpc2lzYXNlY3JldA", "dGhpc2lzYXNlY3JldA"),
            ("token: abcdefghijklmnopqrstuvwxyz", "abcdefghijklmnopqrstuvwxyz"),
        ):
            out = str(redact(text))
            assert "[REDACTED]" in out, text
            assert secret not in out, text

    def test_a_qualified_secret_with_an_identifier_value_still_masks(self):
        # The exemption is scoped to the BARE ``token`` keyword, as the numeric
        # one is: a value that looks like a name is still a secret under a
        # keyword that can only mean a credential.
        for text, secret in (
            ('"auth_token": "depositToken"', "depositToken"),
            ('"access-token": "someOpaqueIdentifier"', "someOpaqueIdentifier"),
            ("password: correctHorseBattery", "correctHorseBattery"),
        ):
            out = str(redact(text))
            assert "[REDACTED]" in out, text
            assert secret not in out, text


class TestQualifiedTokenStemsAreCredentials:
    """``api_token=<secret>`` matched no rule at all and leaked verbatim.

    The bare ``token`` alternative rejects a preceding word character (so
    ``inputToken:`` is not read as a credential, #3274), and the qualified stem
    list held only ``auth_token`` / ``access_token``. Everything between the two
    — ``api_token``, ``bot_token``, ``refresh_token``, ``session_token`` — was
    therefore unmatched, and because no rule fired ``contains_secret`` reported
    the text clean and the fail-closed publish gate let it through. The added
    stems are auth-only on purpose: a generic ``\\w+[_-]token`` would mask
    ``reward_token`` and ``deposit_token``.
    """

    SECRET = "ABCDEFGHIJKLMNOP1234"

    def test_qualified_token_credentials_are_masked(self):
        for key in ("api_token", "api-token", "bot_token", "refresh_token",
                    "session_token", "bearer_token", "auth_token", "access_token"):
            text = f"{key}={self.SECRET}"
            out = str(redact(text))
            assert "[REDACTED]" in out, text
            assert self.SECRET not in out, text
            assert contains_secret(text) is True, text

    def test_defi_token_fields_are_not_credentials(self):
        # The stems are a closed auth vocabulary, not ``<word>_token``.
        for text in (
            '"reward_token": "depositToken"',
            '"deposit_token": "stakingToken"',
            "payment token: 4800000000000000",
        ):
            assert str(redact(text)) == text, text


class TestA64DigitDecimalIsNotAPrivateKey:
    """A `uint256` fuzz argument that prints at exactly 64 decimal digits was
    masked as a private key, because [0-9] is a subset of [0-9a-fA-F] and an
    unprefixed run carries no radix marker — so the rule separated a base-10
    integer from a 256-bit hex key on length alone.

    medusa/echidna shrink a failing call and inline its arguments verbatim into
    `p5_dynamic_analysis/test-results.json` (`raw_args`), p6 quotes the
    counterexample into a candidate's `attackPath`, and `report_proposals`
    redacts finding prose on the way into `report.json` — so the value that
    reproduces the bug reached the deliverable as `[REDACTED]`. Same class as
    #3274/#3348: masking evidence is not a safe default. `contains_secret` also
    failed the publish gate on a p5 artefact holding no secret.
    """

    # Verbatim from the reported artefact: the second `raw_args` argument.
    FUZZ_ARG = "1786432055168651308017607097035416011886801541471009904422530807"
    HEX_KEY = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"

    def test_the_decimal_fuzz_argument_survives(self):
        assert len(self.FUZZ_ARG) == 64 and self.FUZZ_ARG.isdigit()
        text = (
            '"raw_args": "20100171493604396824267457921396499325212, '
            f'{self.FUZZ_ARG}"'
        )
        assert str(redact(text)) == text
        assert contains_secret(text) is False

    def test_a_real_hex_key_is_still_masked(self):
        # The important half: the fix must not widen — an unprefixed key with
        # a-f characters is still a key, wherever it appears.
        assert str(redact(self.HEX_KEY)) == "[REDACTED]"
        assert str(redact(f"deploy with {self.HEX_KEY}")) == "deploy with [REDACTED]"
        assert contains_secret(self.HEX_KEY) is True

    def test_an_0x_prefixed_all_decimal_value_is_still_masked(self):
        # The prefix IS the radix marker: the writer said hex, so the decimal
        # reading is not available and the exemption must not apply.
        assert str(redact("0x" + self.FUZZ_ARG)) == "[REDACTED]"
        assert str(redact("0X" + self.FUZZ_ARG)) == "[REDACTED]"
        assert contains_secret("0x" + self.FUZZ_ARG) is True

    def test_a_labelled_all_decimal_key_is_still_masked(self):
        # The residual miss is bounded by the assignment rule, which masks a
        # LABELLED credential whatever alphabet its value uses — so every
        # machine-written form an all-decimal key could arrive in (a .env line,
        # a JSON config, a hardhat network block) is still caught.
        for text in (f"PRIVATE_KEY={self.FUZZ_ARG}",
                     f"private_key: {self.FUZZ_ARG}",
                     f"private-key={self.FUZZ_ARG}",
                     f'"privateKey": "{self.FUZZ_ARG}"',
                     f"passphrase: {self.FUZZ_ARG}"):
            out = str(redact(text))
            assert "[REDACTED]" in out, text
            assert self.FUZZ_ARG not in out, text

    def test_the_residual_miss_is_a_space_separated_prose_label(self):
        # Stated rather than hidden: the credential stem is `private[_-]?key`,
        # so a hand-written `deployer private key: <64 decimal digits>` matches
        # no rule once the hex64 exemption applies. That needs a human to write
        # a key in prose AND the key to contain none of a-f across 64 hex
        # digits ((10/16)**64), which is not the trade the fix is making — the
        # same prose with a real key still masks.
        prose = f"deployer private key: {self.FUZZ_ARG}"
        assert str(redact(prose)) == prose
        assert "[REDACTED]" in str(redact(f"deployer private key: {self.HEX_KEY}"))

    def test_the_p5_artefact_round_trips_clean(self):
        # The whole shape as p5 writes it, through the object walker the
        # artefact writers use.
        from audit_core.redact import redact_obj

        artefact = {
            "testRuns": [{
                "name": "fuzz_solvency",
                "raw_args": f"20100171493604396824267457921396499325212, {self.FUZZ_ARG}",
                "counterexample": f"deposit({self.FUZZ_ARG})",
            }],
        }
        assert redact_obj(artefact) == artefact
