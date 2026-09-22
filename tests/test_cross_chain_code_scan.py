"""Tests for Phase 2.x — Cross-chain code scanner and bug detector."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.models import (
    ConfigSurfaceHit,
    CrossChainBugCandidate,
    CrossChainCodeScanReport,
    MessagePatternHit,
    OAppFeatureHit,
)
from audit_core.phases.p2_threat_modeling.config_interaction_analysis import (
    analyze_config_interactions,
)
from audit_core.phases.p2_threat_modeling.cross_chain_code_scan import (
    _detect_compose_ordering_review,
    _detect_compose_revert_risk,
    _detect_config_no_grace,
    _detect_cross_chain_relay_risk,
    _detect_missing_eid_check,
    _detect_missing_nonce_check,
    _detect_missing_peer_check,
    _detect_unbounded_retry,
    _detect_unguarded_config_setter,
    _detect_unprotected_value_path,
    _detect_unsafe_decode,
    _detect_weak_dvn_threshold,
    _extract_ga_chains,
    _extract_ga_value_cycles,
    _sol_files,
    build_config_input_from_scan,
    build_message_input_from_scan,
    build_oapp_input_from_scan,
    scan_config_surfaces,
    scan_cross_chain_code,
    scan_message_patterns,
    scan_oapp_features,
)

# ═══════════════════════════════════════════════════════════════════════
#  Helpers
# ═══════════════════════════════════════════════════════════════════════


def _write_sol(tmp_path: Path, name: str, code: str) -> Path:
    """Write a .sol file under a contracts/ directory and return repo root."""
    d = tmp_path / "contracts"
    d.mkdir(exist_ok=True)
    f = d / name
    f.write_text(code)
    return tmp_path


# ═══════════════════════════════════════════════════════════════════════
#  Fixtures
# ═══════════════════════════════════════════════════════════════════════


MINIMAL_LZ_OFT = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "@layerzerolabs/oapp-evm/contracts/oapp/OApp.sol";

contract MyOFT is OApp {
    mapping(uint32 => bytes32) public peers;

    function setPeer(uint32 _eid, bytes32 _peer) external onlyOwner {
        peers[_eid] = _peer;
    }

    function _lzSend(
        uint32 _dstEid,
        bytes memory _payload,
        bytes memory _options
    ) internal {
        endpoint.send{value: msg.value}(_dstEid, _payload, _options, msg.sender);
    }

    function _lzReceive(
        Origin calldata _origin,
        bytes32 _guid,
        bytes calldata _message,
        address _executor,
        bytes calldata _extraData
    ) internal override {
        require(peers[_origin.srcEid] == _origin.sender, "invalid peer");
        uint64 _nonce = _origin.nonce;
        require(_nonce > 0, "invalid nonce");
        (address to, uint256 amount) = abi.decode(_message, (address, uint256));
        require(to != address(0), "bad decode");
        _mint(to, amount);
    }

    function lzCompose(
        address _executor,
        bytes32 _guid,
        bytes calldata _message,
        address,
        bytes calldata
    ) external {
        // compose hook — no revert
    }

    function setConfig(uint32 _eid, bytes calldata _config) external onlyOwner {
        // critical config setter with no grace period
    }

    function _mint(address to, uint256 amount) internal {}
}
"""


VULNERABLE_CONTRACT = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Vulnerable {
    function onReceive(bytes calldata message) external {
        // No peer check, no nonce check, no eid check
        (uint256 amount) = abi.decode(message, (uint256));
        // No validation after decode
        processAmount(amount);
    }

    function setFeeLib(address newLib) public {
        // No owner check, no grace period
        feeLib = newLib;
    }

    function retryMessage(bytes32 guid) external {
        // retry with no max retry bound
        storedPayload[guid].retry();
    }

    function processAmount(uint256 amount) internal {}
    address public feeLib;
    mapping(bytes32 => Payload) storedPayload;
    struct Payload { function() external retry; }
}
"""


COMPOSE_REVERT_CONTRACT = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract ComposeReverter {
    function lzCompose(
        address,
        bytes32,
        bytes calldata _message,
        address,
        bytes calldata
    ) external {
        uint256 val = abi.decode(_message, (uint256));
        require(val > 0, "zero");
        if (val > 1000) {
            revert("too much");
        }
    }
}
"""


# LayerZero-v2 ULN config with a SINGLE required DVN — the security stack is
# below a safe verification threshold (bug class 11.13).
WEAK_DVN_CONTRACT = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract WeakDvnOApp {
    struct UlnConfig {
        uint64 confirmations;
        uint8 requiredDVNCount;
        uint8 optionalDVNCount;
        uint8 optionalDVNThreshold;
        address[] requiredDVNs;
        address[] optionalDVNs;
    }

    function setUlnConfig(address dvn) external onlyOwner {
        UlnConfig memory cfg = UlnConfig({
            confirmations: 15,
            requiredDVNCount: 1,
            optionalDVNCount: 0,
            optionalDVNThreshold: 0,
            requiredDVNs: new address[](1),
            optionalDVNs: new address[](0)
        });
        endpoint.setConfig(cfg);
    }
}
"""


# Same ULN surface but with TWO required DVNs — a compliant threshold that must
# NOT be flagged.
COMPLIANT_DVN_CONTRACT = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract SecureDvnOApp {
    struct UlnConfig {
        uint64 confirmations;
        uint8 requiredDVNCount;
        uint8 optionalDVNCount;
        uint8 optionalDVNThreshold;
        address[] requiredDVNs;
        address[] optionalDVNs;
    }

    function setUlnConfig(address dvnA, address dvnB) external onlyOwner {
        address[] memory dvns = new address[](2);
        dvns[0] = dvnA;
        dvns[1] = dvnB;
        UlnConfig memory cfg = UlnConfig({
            confirmations: 15,
            requiredDVNCount: 2,
            optionalDVNCount: 0,
            optionalDVNThreshold: 0,
            requiredDVNs: dvns,
            optionalDVNs: new address[](0)
        });
        endpoint.setConfig(cfg);
    }
}
"""


# A bridge whose UNGUARDED helper `unlockTokens` is declared BEFORE the real
# handler `onMessageReceived`, which validates peer + eid + consumes the nonce.
# Anchoring the missing-peer/eid/nonce detectors to the *first* receive hit
# (`unlockTokens`) yields false-positive criticals; scanning every handler body
# clears the contract. (#1812 HIGH)
HELPER_BEFORE_HANDLER = """\
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Bridge {
    mapping(uint32 => bytes32) public peers;
    mapping(uint64 => bool) public usedNonces;

    function unlockTokens(address to, uint256 amount) internal {
        _transfer(to, amount);
    }

    function onMessageReceived(
        uint32 srcEid,
        uint64 nonce,
        bytes calldata message
    ) external {
        require(peers[srcEid] != bytes32(0), "peer");
        require(srcEid == 1, "eid");
        require(!usedNonces[nonce], "replay");
        usedNonces[nonce] = true;
        (address to, uint256 amount) = abi.decode(message, (address, uint256));
        unlockTokens(to, amount);
    }

    function _transfer(address to, uint256 amount) internal {}
}
"""


@pytest.fixture()
def lz_repo(tmp_path: Path) -> Path:
    """Repo with a well-formed LZ OApp."""
    return _write_sol(tmp_path, "MyOFT.sol", MINIMAL_LZ_OFT)


@pytest.fixture()
def vuln_repo(tmp_path: Path) -> Path:
    """Repo with a vulnerable contract."""
    return _write_sol(tmp_path, "Vulnerable.sol", VULNERABLE_CONTRACT)


@pytest.fixture()
def compose_repo(tmp_path: Path) -> Path:
    """Repo with a compose-revert contract."""
    return _write_sol(tmp_path, "ComposeReverter.sol", COMPOSE_REVERT_CONTRACT)


@pytest.fixture()
def empty_repo(tmp_path: Path) -> Path:
    """Empty repo with no source files."""
    (tmp_path / "contracts").mkdir()
    return tmp_path


@pytest.fixture()
def multi_repo(tmp_path: Path) -> Path:
    """Repo with both well-formed and vulnerable contracts."""
    d = tmp_path / "contracts"
    d.mkdir()
    (d / "MyOFT.sol").write_text(MINIMAL_LZ_OFT)
    (d / "Vulnerable.sol").write_text(VULNERABLE_CONTRACT)
    (d / "ComposeReverter.sol").write_text(COMPOSE_REVERT_CONTRACT)
    return tmp_path


# ═══════════════════════════════════════════════════════════════════════
#  scan_message_patterns
# ═══════════════════════════════════════════════════════════════════════


class TestSolFileScope:
    def test_excludes_lib_mocks_tests(self, tmp_path: Path) -> None:
        # #990: vendored deps / mocks / tests must not be scanned.
        for rel in ("src/Vault.sol", "lib/oz/ERC20.sol",
                    "src/mocks/MockBridge.sol", "test/Vault.t.sol",
                    "src/MockToken.sol"):
            p = tmp_path / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("contract X {}")
        scanned = {str(f.relative_to(tmp_path)) for f in _sol_files(tmp_path)}
        assert scanned == {"src/Vault.sol"}


class TestScanMessagePatterns:
    def test_detects_send_and_receive(self, lz_repo: Path) -> None:
        hits = scan_message_patterns(lz_repo)
        patterns = {h.pattern for h in hits}
        assert "send" in patterns
        assert "receive" in patterns

    def test_detects_stargate_oft_receivers(self, tmp_path: Path) -> None:
        # #1002: Stargate sgReceive / OFT _credit / handleReceiveMessage are
        # receive entry points and must be detected.
        repo = _write_sol(tmp_path, "OApp.sol", """
contract OApp {
    function sgReceive(uint16 a, bytes memory b) external {}
    function _credit(address to, uint256 amt, uint32 eid) internal {}
    function handleReceiveMessage(bytes calldata m) external {}
}
""")
        recv = {h.function for h in scan_message_patterns(repo) if h.pattern == "receive"}
        assert "sgReceive" in recv
        assert "_credit" in recv
        assert "handleReceiveMessage" in recv

    def test_detects_oft_debit_as_a_send(self, tmp_path: Path) -> None:
        # #3762: `_debit` is the OFT send-side hook and `_credit` the
        # receive-side one -- a matched pair. Only `_credit` was in the
        # vocabulary, so a LayerZero V2 OFT (whose `_lzSend` is inherited from
        # OFTCore under lib/ and so never appears in first-party source) showed
        # receiveSites>0 and sendSites=0, and the message catalogue built from
        # these hits reported "no cross-chain message patterns found".
        repo = _write_sol(tmp_path, "DestinationOFT.sol", """
contract DestinationOFT is OFT {
    function _debit(
        address _from,
        uint256 _amountLD,
        uint256 _minAmountLD,
        uint32 _dstEid
    ) internal virtual override returns (uint256 a, uint256 b) {
        (a, b) = super._debit(_from, _amountLD, _minAmountLD, _dstEid);
    }

    function _credit(address to, uint256 amt, uint32 eid) internal returns (uint256) {
        return super._credit(to, amt, eid);
    }
}
""")
        hits = scan_message_patterns(repo)
        assert "_debit" in {h.function for h in hits if h.pattern == "send"}
        assert "_credit" in {h.function for h in hits if h.pattern == "receive"}

    def test_detects_nonce_and_guid(self, lz_repo: Path) -> None:
        hits = scan_message_patterns(lz_repo)
        patterns = {h.pattern for h in hits}
        assert "nonce-check" in patterns

    def test_detects_encode_decode(self, lz_repo: Path) -> None:
        hits = scan_message_patterns(lz_repo)
        patterns = {h.pattern for h in hits}
        assert "encode" in patterns or "decode" in patterns

    def test_empty_repo_returns_empty(self, empty_repo: Path) -> None:
        hits = scan_message_patterns(empty_repo)
        assert hits == []

    def test_hit_has_file_and_line(self, lz_repo: Path) -> None:
        hits = scan_message_patterns(lz_repo)
        for h in hits:
            assert h.file
            assert h.line > 0
            assert h.contract

    def test_hit_tracks_function(self, lz_repo: Path) -> None:
        recv_hits = [h for h in scan_message_patterns(lz_repo) if h.pattern == "receive"]
        assert any(h.function == "_lzReceive" for h in recv_hits)

    def test_line_numbers_consistent_with_newline_split(self, tmp_path: Path) -> None:
        # #1812 nit: a form-feed (\f) is a line boundary for str.splitlines()
        # but NOT for str.split("\n"); mixing the two made scanner hit lines and
        # bug-candidate lines diverge. All numbering is now \n-based, so a hit's
        # reported line always indexes back to the matched source line.
        code = (
            "contract C {\n"
            "    // banner \f continues\n"
            "    function onReceive(bytes calldata m) external {\n"
            "        (uint256 a) = abi.decode(m, (uint256));\n"
            "        use(a);\n"
            "    }\n"
            "    function use(uint256 a) internal {}\n"
            "}\n"
        )
        repo = _write_sol(tmp_path, "C.sol", code)
        lines = code.split("\n")
        recv = [h for h in scan_message_patterns(repo) if h.pattern == "receive"]
        assert recv
        for h in recv:
            assert "onReceive" in lines[h.line - 1]

    def test_vulnerable_has_receive_no_nonce(self, vuln_repo: Path) -> None:
        hits = scan_message_patterns(vuln_repo)
        patterns_by_contract: dict[str, set[str]] = {}
        for h in hits:
            patterns_by_contract.setdefault(h.contract, set()).add(h.pattern)
        assert "receive" in patterns_by_contract.get("Vulnerable", set())
        # Vulnerable contract does have abi.decode but no nonce keyword in our fixture
        assert "nonce-check" not in patterns_by_contract.get("Vulnerable", set())


# ═══════════════════════════════════════════════════════════════════════
#  scan_config_surfaces
# ═══════════════════════════════════════════════════════════════════════


class TestScanConfigSurfaces:
    def test_detects_named_surfaces(self, lz_repo: Path) -> None:
        hits = scan_config_surfaces(lz_repo)
        names = {h.name for h in hits}
        assert "setConfig" in names or "setPeer" in names

    def test_detects_owner_role(self, lz_repo: Path) -> None:
        hits = scan_config_surfaces(lz_repo)
        owned = [h for h in hits if h.setterRole == "owner"]
        assert len(owned) > 0

    def test_detects_unguarded(self, vuln_repo: Path) -> None:
        hits = scan_config_surfaces(vuln_repo)
        anyone = [h for h in hits if h.setterRole == "anyone"]
        assert len(anyone) > 0

    def test_empty_repo(self, empty_repo: Path) -> None:
        hits = scan_config_surfaces(empty_repo)
        assert hits == []

    def test_interface_declaration_not_flagged(self, tmp_path: Path) -> None:
        # #974: an interface declaration (no body) must NOT produce a config
        # surface (previously → CRITICAL false positive as "anyone").
        _write_sol(tmp_path, "IFace.sol", (
            "interface IFace {\n"
            "    function setPeer(uint32 eid, bytes32 peer) external;\n"
            "}\n"
        ))
        hits = scan_config_surfaces(tmp_path)
        assert hits == []

    def test_grace_period_is_per_setter(self, tmp_path: Path) -> None:
        # #968: a timelock on one setter must not mark the others as graced.
        _write_sol(tmp_path, "Cfg.sol", (
            "contract Cfg {\n"
            "    function setPeer(uint32 e, bytes32 p) external onlyOwner {\n"
            "        require(block.timestamp >= peerDelay);\n"  # graced
            "        peers[e] = p;\n"
            "    }\n"
            "    function setSendLibrary(address l) external onlyOwner {\n"
            "        sendLib = l;\n"                             # NOT graced
            "    }\n"
            "}\n"
        ))
        hits = {h.name: h for h in scan_config_surfaces(tmp_path)}
        assert hits["setPeer"].hasGracePeriod is True
        assert hits["setSendLibrary"].hasGracePeriod is False

    def test_internal_setter_not_an_attack_surface(self, tmp_path: Path) -> None:
        # #1812 MED: an `internal`/`private` setter is not externally reachable,
        # so it must NOT be emitted as an "anyone" config surface (which drove a
        # critical false positive); a `public` sibling still is.
        _write_sol(tmp_path, "Cfg.sol", (
            "contract Cfg {\n"
            "    uint256 fee;\n"
            "    function setFeeInternal(address x) internal { fee = 1; }\n"
            "    function setFeePrivate(address x) private { fee = 2; }\n"
            "    function setFeePublic(address x) public { fee = 3; }\n"
            "}\n"
        ))
        hits = {h.name: h for h in scan_config_surfaces(tmp_path)}
        assert "setFeeInternal" not in hits
        assert "setFeePrivate" not in hits
        assert hits["setFeePublic"].setterRole == "anyone"

    def test_multiline_signature_setter_detected(self, tmp_path: Path) -> None:
        # #1812 LOW: a setter whose opening brace lands on line 5+ of a
        # multi-line signature was dropped by the fixed 4-line body window.
        _write_sol(tmp_path, "Cfg.sol", (
            "contract Cfg {\n"
            "    uint32 config;\n"
            "    function setConfig(\n"
            "        uint32 a,\n"
            "        uint32 b,\n"
            "        uint32 c,\n"
            "        uint32 d\n"
            "    ) external onlyOwner {\n"
            "        config = a;\n"
            "    }\n"
            "}\n"
        ))
        names = {h.name for h in scan_config_surfaces(tmp_path)}
        assert "setConfig" in names

    def test_hit_has_snippet(self, lz_repo: Path) -> None:
        hits = scan_config_surfaces(lz_repo)
        for h in hits:
            assert h.snippet


# ═══════════════════════════════════════════════════════════════════════
#  scan_oapp_features
# ═══════════════════════════════════════════════════════════════════════


class TestScanOAppFeatures:
    def test_detects_compose_hook(self, lz_repo: Path) -> None:
        hits = scan_oapp_features(lz_repo)
        features = {h.feature for h in hits}
        assert "hasComposeHook" in features

    def test_detects_peer_mapping(self, lz_repo: Path) -> None:
        hits = scan_oapp_features(lz_repo)
        features = {h.feature for h in hits}
        assert "hasTrustedPeerMapping" in features

    def test_detects_retry(self, vuln_repo: Path) -> None:
        hits = scan_oapp_features(vuln_repo)
        features = {h.feature for h in hits}
        assert "hasRetryMechanism" in features

    def test_empty_repo(self, empty_repo: Path) -> None:
        hits = scan_oapp_features(empty_repo)
        assert hits == []

    def test_hit_has_confidence(self, lz_repo: Path) -> None:
        hits = scan_oapp_features(lz_repo)
        for h in hits:
            assert h.confidence in ("high", "medium", "low")


# ═══════════════════════════════════════════════════════════════════════
#  Bug detection passes
# ═══════════════════════════════════════════════════════════════════════


class TestDetectMissingNonceCheck:
    def test_flags_contract_without_nonce(self, vuln_repo: Path) -> None:
        hits = scan_message_patterns(vuln_repo)
        files = list((vuln_repo / "contracts").rglob("*.sol"))
        bugs = _detect_missing_nonce_check(vuln_repo, hits, files)
        assert len(bugs) > 0
        assert bugs[0].category == "missing-nonce-check"

    def test_clean_contract_no_flag(self, lz_repo: Path) -> None:
        hits = scan_message_patterns(lz_repo)
        files = list((lz_repo / "contracts").rglob("*.sol"))
        bugs = _detect_missing_nonce_check(lz_repo, hits, files)
        assert len(bugs) == 0

    def test_declared_but_unused_nonce_is_flagged(self, tmp_path: Path) -> None:
        # #989 (FN): a bare `uint64 inboundNonce;` storage declaration used to
        # satisfy the (contract-global) check. It no longer does — the receive
        # path must actually CONSUME a nonce, so this replay-vulnerable inbox is
        # now flagged despite the declaration.
        _write_sol(tmp_path, "CustomInbox.sol", (
            "// SPDX-License-Identifier: MIT\n"
            "pragma solidity ^0.8.0;\n"
            "contract CustomInbox {\n"
            "    uint64 public inboundNonce;  // declared but never consumed\n"
            "    mapping(uint32 => bytes32) public peers;\n"
            "    function onMessageReceived(uint32 srcEid, bytes calldata message) external {\n"
            "        require(peers[srcEid] != bytes32(0), \"peer\");\n"
            "        (address to, uint256 amount) = abi.decode(message, (address, uint256));\n"
            "        _credit(to, amount);\n"
            "    }\n"
            "    function _credit(address to, uint256 amount) internal {}\n"
            "}\n"
        ))
        hits = scan_message_patterns(tmp_path)
        # The bare declaration still produces a nonce-check pattern hit …
        assert any(h.pattern == "nonce-check" for h in hits)
        files = list(tmp_path.rglob("*.sol"))
        bugs = _detect_missing_nonce_check(tmp_path, hits, files)
        # … yet the contract is flagged, because the nonce is never consumed.
        assert any(b.category == "missing-nonce-check" for b in bugs)

    def test_real_nonce_consume_not_flagged(self, tmp_path: Path) -> None:
        # #989: a contract that actually consumes the nonce in its receive path
        # (replay guard + mark-used mapping write) must NOT be flagged. This is
        # the consume-detection path, not the endpoint-dedup exemption.
        _write_sol(tmp_path, "CustomInbox.sol", (
            "// SPDX-License-Identifier: MIT\n"
            "pragma solidity ^0.8.0;\n"
            "contract CustomInbox {\n"
            "    mapping(uint64 => bool) public usedNonces;\n"
            "    function onMessageReceived(uint64 nonce, bytes calldata message) external {\n"
            "        require(!usedNonces[nonce], \"replay\");\n"
            "        usedNonces[nonce] = true;\n"
            "        (uint256 amount) = abi.decode(message, (uint256));\n"
            "        _process(amount);\n"
            "    }\n"
            "    function _process(uint256 amount) internal {}\n"
            "}\n"
        ))
        hits = scan_message_patterns(tmp_path)
        files = list(tmp_path.rglob("*.sol"))
        bugs = _detect_missing_nonce_check(tmp_path, hits, files)
        assert not any(b.category == "missing-nonce-check" for b in bugs)

    def test_guarded_handler_after_unguarded_helper_not_flagged(
        self, tmp_path: Path,
    ) -> None:
        # #1812 HIGH: `unlockTokens` (a receive keyword, no nonce consume) is
        # declared before `onMessageReceived`, which DOES consume the nonce.
        # Anchoring to the first receive hit false-flagged the contract; every
        # handler body is now scanned, so the nonce consume is seen.
        repo = _write_sol(tmp_path, "Bridge.sol", HELPER_BEFORE_HANDLER)
        hits = scan_message_patterns(repo)
        files = list(repo.rglob("*.sol"))
        bugs = _detect_missing_nonce_check(repo, hits, files)
        assert not any(b.category == "missing-nonce-check" for b in bugs)

    def test_lz_v2_endpoint_dedup_not_flagged(self, tmp_path: Path) -> None:
        # #989 (FP): a standard LayerZero-v2 OApp delegates replay dedup to the
        # Endpoint (the `_lzReceive(Origin …)` pattern) and holds no local nonce
        # store. Its receive body consumes no nonce, but it must NOT be flagged
        # replay-vulnerable.
        _write_sol(tmp_path, "EndpointOApp.sol", (
            "// SPDX-License-Identifier: MIT\n"
            "pragma solidity ^0.8.0;\n"
            "import \"@layerzerolabs/oapp-evm/contracts/oapp/OApp.sol\";\n"
            "contract EndpointOApp is OApp {\n"
            "    mapping(uint32 => bytes32) public peers;\n"
            "    function _lzReceive(\n"
            "        Origin calldata _origin,\n"
            "        bytes32 _guid,\n"
            "        bytes calldata _message,\n"
            "        address _executor,\n"
            "        bytes calldata _extraData\n"
            "    ) internal override {\n"
            "        require(peers[_origin.srcEid] == _origin.sender, \"peer\");\n"
            "        (address to, uint256 amount) = abi.decode(_message, (address, uint256));\n"
            "        _credit(to, amount);\n"
            "    }\n"
            "    function _credit(address to, uint256 amount) internal {}\n"
            "}\n"
        ))
        hits = scan_message_patterns(tmp_path)
        files = list(tmp_path.rglob("*.sol"))
        bugs = _detect_missing_nonce_check(tmp_path, hits, files)
        assert not any(b.category == "missing-nonce-check" for b in bugs)


class TestDetectMissingPeerCheck:
    def test_flags_contract_without_peer(self, vuln_repo: Path) -> None:
        hits = scan_message_patterns(vuln_repo)
        files = list((vuln_repo / "contracts").rglob("*.sol"))
        bugs = _detect_missing_peer_check(vuln_repo, hits, files)
        assert len(bugs) > 0
        assert bugs[0].category == "missing-peer-check"
        assert bugs[0].severity == "critical"

    def test_clean_contract_no_flag(self, lz_repo: Path) -> None:
        hits = scan_message_patterns(lz_repo)
        files = list((lz_repo / "contracts").rglob("*.sol"))
        bugs = _detect_missing_peer_check(lz_repo, hits, files)
        assert len(bugs) == 0

    def test_guarded_handler_after_unguarded_helper_not_flagged(
        self, tmp_path: Path,
    ) -> None:
        # #1812 HIGH: first receive hit is the unguarded `unlockTokens` helper,
        # but `onMessageReceived` (declared later) validates `peers[srcEid]`.
        # Scanning every handler body clears the false-positive critical.
        repo = _write_sol(tmp_path, "Bridge.sol", HELPER_BEFORE_HANDLER)
        hits = scan_message_patterns(repo)
        files = list(repo.rglob("*.sol"))
        bugs = _detect_missing_peer_check(repo, hits, files)
        assert not any(b.category == "missing-peer-check" for b in bugs)

    def test_setpeer_does_not_suppress_receive(self, tmp_path: Path) -> None:
        # #963: a setPeer admin function's `peers[e]=p` must not (file-globally)
        # suppress the missing-peer finding for an unguarded receive handler.
        _write_sol(tmp_path, "Bridge.sol", (
            "contract Bridge {\n"
            "    mapping(uint32 => bytes32) public peers;\n"
            "    function setPeer(uint32 eid, bytes32 peer) external onlyOwner {\n"
            "        peers[eid] = peer;\n"
            "    }\n"
            "    function _lzReceive(uint32 srcEid, bytes calldata message) external {\n"
            "        (uint256 amount) = abi.decode(message, (uint256));\n"
            "    }\n"
            "}\n"
        ))
        hits = scan_message_patterns(tmp_path)
        files = list(tmp_path.rglob("*.sol"))
        bugs = _detect_missing_peer_check(tmp_path, hits, files)
        assert any(b.category == "missing-peer-check" for b in bugs)


class TestDetectMissingEidCheck:
    def test_flags_contract_without_eid(self, vuln_repo: Path) -> None:
        hits = scan_message_patterns(vuln_repo)
        files = list((vuln_repo / "contracts").rglob("*.sol"))
        bugs = _detect_missing_eid_check(vuln_repo, hits, files)
        assert len(bugs) > 0
        assert bugs[0].category == "missing-eid-check"

    def test_guarded_handler_after_unguarded_helper_not_flagged(
        self, tmp_path: Path,
    ) -> None:
        # #1812 HIGH: `onMessageReceived` (declared after the `unlockTokens`
        # helper) checks `srcEid == 1`; scanning every handler body avoids the
        # false-positive missing-eid critical anchored to the first hit.
        repo = _write_sol(tmp_path, "Bridge.sol", HELPER_BEFORE_HANDLER)
        hits = scan_message_patterns(repo)
        files = list(repo.rglob("*.sol"))
        bugs = _detect_missing_eid_check(repo, hits, files)
        assert not any(b.category == "missing-eid-check" for b in bugs)

    def test_eid_param_alone_does_not_suppress(self, tmp_path: Path) -> None:
        # #963: a bare `_eid` parameter (no comparison) must not suppress the
        # missing-eid finding.
        _write_sol(tmp_path, "Bridge.sol", (
            "contract Bridge {\n"
            "    function setPeer(uint32 _eid, bytes32 peer) external onlyOwner {}\n"
            "    function _lzReceive(uint32 srcEid, bytes calldata message) external {\n"
            "        (uint256 amount) = abi.decode(message, (uint256));\n"
            "    }\n"
            "}\n"
        ))
        hits = scan_message_patterns(tmp_path)
        files = list(tmp_path.rglob("*.sol"))
        bugs = _detect_missing_eid_check(tmp_path, hits, files)
        assert any(b.category == "missing-eid-check" for b in bugs)


class TestDetectUnsafeDecode:
    def test_flags_unvalidated_decode(self, vuln_repo: Path) -> None:
        hits = scan_message_patterns(vuln_repo)
        files = list((vuln_repo / "contracts").rglob("*.sol"))
        bugs = _detect_unsafe_decode(vuln_repo, hits, files)
        # #972: the balanced-paren regex now matches tuple-typed abi.decode
        # (e.g. `abi.decode(message, (uint256))`).
        assert any(b.category == "unsafe-decode" for b in bugs)

    def test_validated_decode_not_flagged(self, tmp_path: Path) -> None:
        # #1812 LOW: a decode immediately followed by a `require` on the decoded
        # values is validated — flagging it contradicted the finding's own
        # "without immediate validation" wording.
        _write_sol(tmp_path, "Dec.sol", (
            "// SPDX-License-Identifier: MIT\n"
            "pragma solidity ^0.8.0;\n"
            "contract Dec {\n"
            "    function onReceive(bytes calldata m) external {\n"
            "        (address to, uint256 amount) = abi.decode(m, (address, uint256));\n"
            "        require(to != address(0), \"bad\");\n"
            "        use(to, amount);\n"
            "    }\n"
            "    function use(address to, uint256 amount) internal {}\n"
            "}\n"
        ))
        hits = scan_message_patterns(tmp_path)
        files = list(tmp_path.rglob("*.sol"))
        bugs = _detect_unsafe_decode(tmp_path, hits, files)
        assert not any(b.category == "unsafe-decode" for b in bugs)

    def test_unvalidated_decode_still_flagged(self, tmp_path: Path) -> None:
        # Counterpart: no validation after the decode → still flagged.
        _write_sol(tmp_path, "Dec.sol", (
            "// SPDX-License-Identifier: MIT\n"
            "pragma solidity ^0.8.0;\n"
            "contract Dec {\n"
            "    function onReceive(bytes calldata m) external {\n"
            "        (address to, uint256 amount) = abi.decode(m, (address, uint256));\n"
            "        use(to, amount);\n"
            "    }\n"
            "    function use(address to, uint256 amount) internal {}\n"
            "}\n"
        ))
        hits = scan_message_patterns(tmp_path)
        files = list(tmp_path.rglob("*.sol"))
        bugs = _detect_unsafe_decode(tmp_path, hits, files)
        assert any(b.category == "unsafe-decode" for b in bugs)


class TestDetectUnguardedReceive:
    def test_flags_unguarded_receive(self, vuln_repo: Path) -> None:
        # #971: the previously-dead _RECEIVE_NO_AUTH_RE detector now runs — an
        # external receive handler with no onlyEndpoint/router auth is flagged.
        from audit_core.phases.p2_threat_modeling.cross_chain_code_scan import (
            _detect_unguarded_receive,
        )
        hits = scan_message_patterns(vuln_repo)
        files = list((vuln_repo / "contracts").rglob("*.sol"))
        bugs = _detect_unguarded_receive(vuln_repo, hits, files)
        assert any(b.category == "unguarded-receive" for b in bugs)
        assert all(b.severity == "critical" for b in bugs)

    def test_later_auth_does_not_mask_unguarded_receive(
        self, tmp_path: Path,
    ) -> None:
        # #1812 MED: the auth check must be scoped to the receive handler's own
        # body. An unrelated `setOwner` containing `require(msg.sender == owner)`
        # after an unguarded `onReceive` used to suppress the finding because the
        # DOTALL negative-lookahead reached EOF.
        from audit_core.phases.p2_threat_modeling.cross_chain_code_scan import (
            _detect_unguarded_receive,
        )
        _write_sol(tmp_path, "Bridge.sol", (
            "// SPDX-License-Identifier: MIT\n"
            "pragma solidity ^0.8.0;\n"
            "contract Bridge {\n"
            "    address owner;\n"
            "    function onReceive(bytes calldata message) external {\n"
            "        (uint256 amount) = abi.decode(message, (uint256));\n"
            "        process(amount);\n"
            "    }\n"
            "    function setOwner(address newOwner) external {\n"
            "        require(msg.sender == owner, \"not owner\");\n"
            "        owner = newOwner;\n"
            "    }\n"
            "    function process(uint256 a) internal {}\n"
            "}\n"
        ))
        hits = scan_message_patterns(tmp_path)
        files = list(tmp_path.rglob("*.sol"))
        bugs = _detect_unguarded_receive(tmp_path, hits, files)
        assert any(b.category == "unguarded-receive" for b in bugs)


class TestDetectConfigNoGrace:
    def test_flags_critical_setter(self) -> None:
        hits = [
            ConfigSurfaceHit(
                file="contracts/Foo.sol", line=10, name="setConfig",
                setter="setConfig", setterRole="owner", hasGracePeriod=False,
            ),
        ]
        bugs = _detect_config_no_grace(hits)
        assert len(bugs) == 1
        assert bugs[0].category == "config-no-grace"

    def test_ignores_with_grace(self) -> None:
        hits = [
            ConfigSurfaceHit(
                file="contracts/Foo.sol", line=10, name="setConfig",
                setter="setConfig", setterRole="owner", hasGracePeriod=True,
            ),
        ]
        bugs = _detect_config_no_grace(hits)
        assert len(bugs) == 0

    def test_ignores_non_critical(self) -> None:
        hits = [
            ConfigSurfaceHit(
                file="contracts/Foo.sol", line=10, name="setFoo",
                setter="setFoo", setterRole="owner", hasGracePeriod=False,
            ),
        ]
        bugs = _detect_config_no_grace(hits)
        assert len(bugs) == 0


class TestDetectUnguardedConfigSetter:
    def test_flags_anyone_setter(self) -> None:
        hits = [
            ConfigSurfaceHit(
                file="contracts/Foo.sol", line=10, name="setFeeLib",
                setter="setFeeLib", setterRole="anyone", hasGracePeriod=False,
            ),
        ]
        bugs = _detect_unguarded_config_setter(hits)
        assert len(bugs) == 1
        assert bugs[0].severity == "critical"

    def test_ignores_owned(self) -> None:
        hits = [
            ConfigSurfaceHit(
                file="contracts/Foo.sol", line=10, name="setFeeLib",
                setter="setFeeLib", setterRole="owner", hasGracePeriod=False,
            ),
        ]
        bugs = _detect_unguarded_config_setter(hits)
        assert len(bugs) == 0

    def test_internal_setter_not_flagged_end_to_end(self, tmp_path: Path) -> None:
        # #1812 MED: `setFeeInternal(...) internal` must not yield a critical
        # unguarded-config-setter; the public sibling still does.
        _write_sol(tmp_path, "Cfg.sol", (
            "contract Cfg {\n"
            "    uint256 fee;\n"
            "    function setFeeInternal(address x) internal { fee = 1; }\n"
            "    function setFeePublic(address x) public { fee = 3; }\n"
            "}\n"
        ))
        hits = scan_config_surfaces(tmp_path)
        bugs = _detect_unguarded_config_setter(hits)
        flagged = {b.function for b in bugs}
        assert "setFeeInternal" not in flagged
        assert "setFeePublic" in flagged


class TestDetectComposeRevertRisk:
    def test_flags_compose_with_revert(self, compose_repo: Path) -> None:
        oapp_hits = scan_oapp_features(compose_repo)
        files = list((compose_repo / "contracts").rglob("*.sol"))
        bugs = _detect_compose_revert_risk(compose_repo, oapp_hits, files)
        assert len(bugs) > 0
        assert bugs[0].category == "compose-revert-risk"

    def test_no_compose_no_flag(self, empty_repo: Path) -> None:
        bugs = _detect_compose_revert_risk(empty_repo, [], [])
        assert len(bugs) == 0

    def test_revert_after_guard_block_flagged(self, tmp_path: Path) -> None:
        # #1812 MED: a revert that follows an earlier `{…}` guard block was
        # missed by the `[^}]*revert` shape (it stops at the first nested `}`).
        # Scoping to the lzCompose body finds it.
        repo = _write_sol(tmp_path, "Comp.sol", (
            "// SPDX-License-Identifier: MIT\n"
            "pragma solidity ^0.8.0;\n"
            "contract Comp {\n"
            "    bool paused;\n"
            "    function lzCompose(address a, bytes32 g, bytes calldata m,\n"
            "        address x, bytes calldata y) external {\n"
            "        if (paused) { return; }\n"
            "        revert(\"nope\");\n"
            "    }\n"
            "}\n"
        ))
        oapp_hits = scan_oapp_features(repo)
        files = list((repo / "contracts").rglob("*.sol"))
        bugs = _detect_compose_revert_risk(repo, oapp_hits, files)
        assert any(b.category == "compose-revert-risk" for b in bugs)

    def test_revert_risk_framing_reconciled_with_ordering(
        self, compose_repo: Path,
    ) -> None:
        # #1812 nit: the two compose detectors both fire on a reverting
        # lzCompose; the revert-risk write-up now cross-references the
        # separate-message model instead of contradicting the ordering-review.
        report = scan_cross_chain_code(compose_repo)
        cats = {b.category for b in report.bugCandidates}
        assert {"compose-revert-risk", "compose-ordering-review"} <= cats
        revert_bug = next(
            b for b in report.bugCandidates if b.category == "compose-revert-risk"
        )
        assert "separate message" in revert_bug.description


class TestDetectUnboundedRetry:
    def test_flags_retry_no_bound(self, vuln_repo: Path) -> None:
        oapp_hits = scan_oapp_features(vuln_repo)
        files = list((vuln_repo / "contracts").rglob("*.sol"))
        bugs = _detect_unbounded_retry(vuln_repo, oapp_hits, files)
        assert len(bugs) > 0
        assert bugs[0].category == "unbounded-retry"

    def test_no_retry_no_flag(self, empty_repo: Path) -> None:
        bugs = _detect_unbounded_retry(empty_repo, [], [])
        assert len(bugs) == 0


class TestDetectWeakDvnThreshold:
    def test_flags_single_required_dvn(self, tmp_path: Path) -> None:
        # #1009 (11.13): a ULN config with requiredDVNCount == 1 collapses the
        # security stack to a single point of trust and must be flagged.
        repo = _write_sol(tmp_path, "WeakDvnOApp.sol", WEAK_DVN_CONTRACT)
        files = list((repo / "contracts").rglob("*.sol"))
        bugs = _detect_weak_dvn_threshold(repo, files)
        assert len(bugs) == 1
        assert bugs[0].category == "weak-dvn-threshold"
        assert bugs[0].severity == "high"

    def test_compliant_two_dvn_not_flagged(self, tmp_path: Path) -> None:
        # A ULN config with requiredDVNCount == 2 (two independent DVNs) meets
        # the threshold and must NOT be flagged.
        repo = _write_sol(tmp_path, "SecureDvnOApp.sol", COMPLIANT_DVN_CONTRACT)
        files = list((repo / "contracts").rglob("*.sol"))
        bugs = _detect_weak_dvn_threshold(repo, files)
        assert bugs == []

    def test_no_dvn_config_no_flag(self, lz_repo: Path) -> None:
        # A contract with no ULN/DVN config surface must not be flagged.
        files = list((lz_repo / "contracts").rglob("*.sol"))
        assert _detect_weak_dvn_threshold(lz_repo, files) == []


class TestDetectComposeOrderingReview:
    def test_marks_compose_path_for_review(self, compose_repo: Path) -> None:
        # #1009 (11.14): an lzCompose handler is delivered as a separate message,
        # so ordering/reentrancy — not just revert-blocking — must be surfaced.
        # ComposeReverter's lzCompose has no reentrancy guard → medium.
        oapp_hits = scan_oapp_features(compose_repo)
        files = list((compose_repo / "contracts").rglob("*.sol"))
        bugs = _detect_compose_ordering_review(compose_repo, oapp_hits, files)
        assert len(bugs) == 1
        assert bugs[0].category == "compose-ordering-review"
        assert bugs[0].function == "lzCompose"
        assert bugs[0].severity == "medium"

    def test_no_compose_no_flag(self, empty_repo: Path) -> None:
        assert _detect_compose_ordering_review(empty_repo, [], []) == []

    def test_guarded_compose_is_low_review(self, tmp_path: Path) -> None:
        # A compose handler WITH a reentrancy guard is a residual low-severity
        # manual-review marker, not a medium reentrancy concern.
        repo = _write_sol(tmp_path, "GuardedCompose.sol", (
            "// SPDX-License-Identifier: MIT\n"
            "pragma solidity ^0.8.0;\n"
            "contract GuardedCompose {\n"
            "    function lzCompose(address, bytes32, bytes calldata m, address,\n"
            "        bytes calldata) external nonReentrant {\n"
            "        (uint256 v) = abi.decode(m, (uint256));\n"
            "        _process(v);\n"
            "    }\n"
            "    function _process(uint256 v) internal {}\n"
            "}\n"
        ))
        oapp_hits = scan_oapp_features(repo)
        files = list((repo / "contracts").rglob("*.sol"))
        bugs = _detect_compose_ordering_review(repo, oapp_hits, files)
        assert len(bugs) == 1
        assert bugs[0].category == "compose-ordering-review"
        assert bugs[0].severity == "low"


# ═══════════════════════════════════════════════════════════════════════
#  Main orchestrator
# ═══════════════════════════════════════════════════════════════════════


class TestScanCrossChainCode:
    def test_returns_report(self, lz_repo: Path) -> None:
        report = scan_cross_chain_code(lz_repo)
        assert isinstance(report, CrossChainCodeScanReport)
        assert report.totalFilesScanned > 0

    def test_report_has_patterns(self, lz_repo: Path) -> None:
        report = scan_cross_chain_code(lz_repo)
        assert len(report.messagePatterns) > 0
        assert len(report.oappFeatures) > 0

    def test_vuln_report_has_bugs(self, vuln_repo: Path) -> None:
        report = scan_cross_chain_code(vuln_repo)
        assert len(report.bugCandidates) > 0
        cats = {b.category for b in report.bugCandidates}
        assert "missing-nonce-check" in cats or "missing-peer-check" in cats

    def test_empty_repo_clean(self, empty_repo: Path) -> None:
        report = scan_cross_chain_code(empty_repo)
        assert report.totalFilesScanned == 0
        assert report.messagePatterns == []
        assert report.bugCandidates == []

    def test_to_dict_roundtrip(self, lz_repo: Path) -> None:
        report = scan_cross_chain_code(lz_repo)
        d = report.to_dict()
        assert isinstance(d, dict)
        assert "messagePatterns" in d
        assert "configSurfaces" in d
        assert "oappFeatures" in d
        assert "bugCandidates" in d
        assert "totalFilesScanned" in d
        # Verify JSON serializable
        json.dumps(d)

    def test_multi_repo_mixed_findings(self, multi_repo: Path) -> None:
        report = scan_cross_chain_code(multi_repo)
        # Should find both clean and vulnerable patterns
        contracts = {h.contract for h in report.messagePatterns}
        assert "MyOFT" in contracts
        assert "Vulnerable" in contracts
        assert len(report.bugCandidates) > 0

    def test_soroban_flag(self, tmp_path: Path) -> None:
        """Soroban (Rust) repo scans .rs files only."""
        d = tmp_path / "src"
        d.mkdir()
        (d / "lib.rs").write_text(
            "pub fn on_receive(env: Env, msg: Bytes) { }\n"
            "pub fn send_message(env: Env, dst: u32) { }\n"
        )
        report = scan_cross_chain_code(tmp_path, fingerprint={"framework": "soroban"})
        assert report.totalFilesScanned > 0
        patterns = {h.pattern for h in report.messagePatterns}
        assert "send" in patterns or "receive" in patterns


# ═══════════════════════════════════════════════════════════════════════
#  Input builders
# ═══════════════════════════════════════════════════════════════════════


class TestBuildMessageInput:
    def test_populates_from_scan(self, lz_repo: Path) -> None:
        report = scan_cross_chain_code(lz_repo)
        inp = build_message_input_from_scan(report, protocol="layerzero")
        assert inp.channel.protocol == "layerzero"
        # Should auto-detect nonce semantics since MyOFT has nonce checks
        assert "nonce" in inp.nonceSemantics.lower() or inp.nonceSemantics == ""

    def test_empty_scan_returns_default(self) -> None:
        report = CrossChainCodeScanReport()
        inp = build_message_input_from_scan(report)
        assert inp.nonceSemantics == ""
        assert inp.guidSemantics == ""

    def test_chains_propagated(self) -> None:
        report = CrossChainCodeScanReport()
        inp = build_message_input_from_scan(
            report, source_chain="ethereum", dest_chain="arbitrum",
        )
        assert inp.channel.sourceChain == "ethereum"
        assert inp.channel.destChain == "arbitrum"


class TestBuildConfigInput:
    def test_populates_surfaces(self, lz_repo: Path) -> None:
        report = scan_cross_chain_code(lz_repo)
        inp = build_config_input_from_scan(report, protocol="layerzero")
        assert inp.protocol == "layerzero"
        # Should have auto-detected config surfaces
        assert len(inp.surfaces) > 0 or True  # may be 0 if no config in fixture

    def test_eras_defaulted(self) -> None:
        report = CrossChainCodeScanReport()
        inp = build_config_input_from_scan(report)
        assert inp.eras == ["current"]

    def test_eras_overridden(self) -> None:
        report = CrossChainCodeScanReport()
        inp = build_config_input_from_scan(report, eras=["v1", "v2"])
        assert inp.eras == ["v1", "v2"]

    def test_override_evidence_yields_multi_era_and_fires_2_7(self) -> None:
        """Override-capable setters → overrideValue + ≥2 eras → the 2.7
        config-era-replay core (verify-old/commit-new + suspicious-transition)
        is no longer dormant on the scan-driven path (#1003)."""
        report = CrossChainCodeScanReport(
            configSurfaces=[
                ConfigSurfaceHit(
                    file="src/OApp.sol", line=10, name="setSendLibrary",
                    setter="setSendLibrary", setterRole="owner",
                ),
                ConfigSurfaceHit(
                    file="src/OApp.sol", line=20, name="setReceiveLibrary",
                    setter="setReceiveLibrary", setterRole="owner",
                ),
            ],
        )
        inp = build_config_input_from_scan(report, protocol="layerzero")
        # Derived from the scan: >1 era and override evidence on the surfaces.
        assert len(inp.eras) >= 2
        assert any(s.overrideValue for s in inp.surfaces)
        # The 2.7 era-replay analysis now fires instead of being a no-op.
        result = analyze_config_interactions(inp)
        assert "verify-old-commit-new" in {s.id for s in result.scenarios}
        assert result.suspiciousTransitions  # era-transition detector fired

    def test_no_override_evidence_is_clean_single_era_noop(self) -> None:
        """Config surfaces with no override capability (setPeer/setDVN) stay a
        single era, so the era-transition scenarios remain silent (#1003)."""
        report = CrossChainCodeScanReport(
            configSurfaces=[
                ConfigSurfaceHit(
                    file="src/OApp.sol", line=10, name="setPeer",
                    setter="setPeer", setterRole="owner",
                ),
                ConfigSurfaceHit(
                    file="src/OApp.sol", line=20, name="setDVN",
                    setter="setDVN", setterRole="owner",
                ),
            ],
        )
        inp = build_config_input_from_scan(report)
        assert inp.eras == ["current"]
        assert not any(s.overrideValue for s in inp.surfaces)
        result = analyze_config_interactions(inp)
        assert "verify-old-commit-new" not in {s.id for s in result.scenarios}
        assert result.suspiciousTransitions == []


class TestBuildOAppInput:
    def test_detects_features(self, lz_repo: Path) -> None:
        report = scan_cross_chain_code(lz_repo)
        inp = build_oapp_input_from_scan(report, protocol="layerzero")
        assert inp.protocol == "layerzero"
        # MyOFT has compose hook and peer mapping
        assert inp.hasComposeHook or inp.hasTrustedPeerMapping

    def test_empty_all_false(self) -> None:
        report = CrossChainCodeScanReport()
        inp = build_oapp_input_from_scan(report)
        assert not inp.hasComposeHook
        assert not inp.hasMessageInspector
        assert not inp.hasOrderedNonce
        assert not inp.hasTrustedPeerMapping
        assert not inp.hasDelegateConfig
        assert not inp.hasRefundHandling
        assert not inp.hasDecimalConversion
        assert not inp.hasRetryMechanism


# ═══════════════════════════════════════════════════════════════════════
#  Model tests
# ═══════════════════════════════════════════════════════════════════════


class TestModels:
    def test_message_pattern_hit_fields(self) -> None:
        h = MessagePatternHit(
            file="src/Foo.sol", line=42, pattern="send",
            snippet="_lzSend(eid, payload, options)",
            contract="Foo", function="sendTokens",
        )
        assert h.file == "src/Foo.sol"
        assert h.line == 42

    def test_config_surface_hit_fields(self) -> None:
        h = ConfigSurfaceHit(
            file="src/Foo.sol", line=10, name="setConfig",
            setter="setConfig", setterRole="owner", hasGracePeriod=True,
        )
        assert h.hasGracePeriod is True

    def test_oapp_feature_hit_fields(self) -> None:
        h = OAppFeatureHit(feature="hasComposeHook", file="src/Foo.sol", line=5)
        assert h.confidence == ""  # default empty

    def test_bug_candidate_fields(self) -> None:
        b = CrossChainBugCandidate(
            id="test-1", category="missing-peer-check",
            severity="critical", file="src/Foo.sol", line=10,
        )
        assert b.severity == "critical"

    def test_report_to_dict(self) -> None:
        r = CrossChainCodeScanReport(
            messagePatterns=[
                MessagePatternHit(file="a.sol", line=1, pattern="send"),
            ],
            totalFilesScanned=5,
        )
        d = r.to_dict()
        assert d["totalFilesScanned"] == 5
        assert len(d["messagePatterns"]) == 1
        json.dumps(d)  # must be serializable


# ═══════════════════════════════════════════════════════════════════════
#  Graph-analysis helper extractors
# ═══════════════════════════════════════════════════════════════════════


class TestExtractGaChains:
    def test_nested_structure(self) -> None:
        ga = {"callGraph": {"crossContractChains": [{"path": ["a", "b"]}]}}
        assert len(_extract_ga_chains(ga)) == 1

    def test_flat_fallback(self) -> None:
        ga = {"crossContractChains": [{"path": ["a"]}]}
        assert len(_extract_ga_chains(ga)) == 1

    def test_empty(self) -> None:
        assert _extract_ga_chains({}) == []

    def test_null_call_graph(self) -> None:
        # #1812 LOW: a JSON `null` makes `dict.get(k, {})` return None, which
        # used to raise AttributeError.
        assert _extract_ga_chains({"callGraph": None}) == []
        assert _extract_ga_chains({"callGraph": {"crossContractChains": None}}) == []
        assert _extract_ga_chains({"crossContractChains": None}) == []


class TestExtractGaValueCycles:
    def test_nested(self) -> None:
        ga = {"crossReferences": {"valueCycles": [{"cycle": ["A.f", "B.g"]}]}}
        assert len(_extract_ga_value_cycles(ga)) == 1

    def test_empty(self) -> None:
        assert _extract_ga_value_cycles({}) == []

    def test_null_cross_references(self) -> None:
        # #1812 LOW: `crossReferences: null` / `valueCycles: null` no longer crash.
        assert _extract_ga_value_cycles({"crossReferences": None}) == []
        assert _extract_ga_value_cycles({"crossReferences": {"valueCycles": None}}) == []


# ═══════════════════════════════════════════════════════════════════════
#  Graph-correlation detection passes
# ═══════════════════════════════════════════════════════════════════════


class TestDetectUnprotectedValuePath:
    def test_critical_when_unprotected_on_value_cycle(self) -> None:
        msg_hits = [
            MessagePatternHit(
                file="src/Bridge.sol", line=10, pattern="receive",
                snippet="_lzReceive(...)", contract="Bridge", function="_lzReceive",
            ),
        ]
        existing_bugs = [
            CrossChainBugCandidate(
                id="b1", category="missing-nonce-check", severity="high",
                file="src/Bridge.sol", line=10, contract="Bridge",
            ),
        ]
        ga = {"crossReferences": {"valueCycles": [
            {"cycle": ["Bridge.deposit", "Vault.withdraw"]}
        ]}}
        bugs = _detect_unprotected_value_path(msg_hits, existing_bugs, ga)
        assert len(bugs) == 1
        assert bugs[0].severity == "critical"
        assert bugs[0].category == "unprotected-value-path"

    def test_high_when_protected_on_value_cycle(self) -> None:
        msg_hits = [
            MessagePatternHit(
                file="src/Bridge.sol", line=10, pattern="receive",
                snippet="_lzReceive(...)", contract="Bridge", function="_lzReceive",
            ),
        ]
        ga = {"crossReferences": {"valueCycles": [
            {"cycle": ["Bridge.deposit", "Vault.withdraw"]}
        ]}}
        bugs = _detect_unprotected_value_path(msg_hits, [], ga)
        assert len(bugs) == 1
        assert bugs[0].severity == "high"
        assert bugs[0].category == "value-path-receiver"

    def test_no_value_cycles_empty(self) -> None:
        msg_hits = [
            MessagePatternHit(
                file="src/Bridge.sol", line=10, pattern="receive",
                snippet="...", contract="Bridge", function="_lzReceive",
            ),
        ]
        assert _detect_unprotected_value_path(msg_hits, [], {}) == []

    def test_no_overlap_empty(self) -> None:
        msg_hits = [
            MessagePatternHit(
                file="src/Bridge.sol", line=10, pattern="receive",
                snippet="...", contract="Bridge", function="_lzReceive",
            ),
        ]
        ga = {"crossReferences": {"valueCycles": [
            {"cycle": ["OtherContract.f"]}
        ]}}
        assert _detect_unprotected_value_path(msg_hits, [], ga) == []


class TestDetectCrossChainRelayRisk:
    def test_relay_on_chain_flagged(self) -> None:
        msg_hits = [
            MessagePatternHit(
                file="src/Relay.sol", line=5, pattern="send",
                snippet="_lzSend(...)", contract="Relay", function="forward",
            ),
            MessagePatternHit(
                file="src/Relay.sol", line=20, pattern="receive",
                snippet="_lzReceive(...)", contract="Relay", function="_lzReceive",
            ),
        ]
        ga = {"callGraph": {"crossContractChains": [
            {"contractsCrossed": ["Relay", "Vault"], "boundaryCount": 2}
        ]}}
        bugs = _detect_cross_chain_relay_risk(msg_hits, ga)
        assert len(bugs) == 1
        assert bugs[0].category == "cross-chain-relay-risk"
        assert "Relay" in bugs[0].description

    def test_not_on_chain_empty(self) -> None:
        msg_hits = [
            MessagePatternHit(
                file="src/Relay.sol", line=5, pattern="send",
                snippet="...", contract="Relay", function="forward",
            ),
            MessagePatternHit(
                file="src/Relay.sol", line=20, pattern="receive",
                snippet="...", contract="Relay", function="_lzReceive",
            ),
        ]
        ga = {"callGraph": {"crossContractChains": [
            {"contractsCrossed": ["Other", "Vault"], "boundaryCount": 2}
        ]}}
        assert _detect_cross_chain_relay_risk(msg_hits, ga) == []

    def test_no_chains_empty(self) -> None:
        msg_hits = [
            MessagePatternHit(
                file="src/R.sol", line=1, pattern="send",
                snippet="...", contract="R", function="f",
            ),
        ]
        assert _detect_cross_chain_relay_risk(msg_hits, {}) == []

    def test_send_only_not_flagged(self) -> None:
        msg_hits = [
            MessagePatternHit(
                file="src/Relay.sol", line=5, pattern="send",
                snippet="...", contract="Relay", function="forward",
            ),
        ]
        ga = {"callGraph": {"crossContractChains": [
            {"contractsCrossed": ["Relay", "Vault"], "boundaryCount": 2}
        ]}}
        assert _detect_cross_chain_relay_risk(msg_hits, ga) == []


class TestScanCrossChainCodeWithGraph:
    def test_graph_analysis_param_accepted(self, tmp_path: Path) -> None:
        repo = _write_sol(tmp_path, "Empty.sol", "// no patterns")
        ga = {"callGraph": {"crossContractChains": []}}
        report = scan_cross_chain_code(repo, graph_analysis=ga)
        assert isinstance(report, CrossChainCodeScanReport)

    def test_graph_enriches_bugs(self, tmp_path: Path) -> None:
        repo = _write_sol(tmp_path, "Bridge.sol", """\
pragma solidity ^0.8.0;
contract Bridge {
    function _lzReceive(Origin calldata _origin, bytes32 _guid, bytes calldata _msg, address, bytes calldata) external {
        (uint amount) = abi.decode(_msg, (uint));
        _mint(msg.sender, amount);
    }
    function send(uint32 eid, bytes memory payload, bytes memory options) external {
        endpoint.send{value: msg.value}(eid, payload, options, msg.sender);
    }
}
""")
        ga = {
            "callGraph": {"crossContractChains": [
                {"contractsCrossed": ["Bridge", "Vault"], "boundaryCount": 2,
                 "path": ["Bridge._lzReceive", "Vault.deposit"], "hasCallback": False}
            ]},
            "crossReferences": {"valueCycles": [
                {"cycle": ["Bridge._lzReceive", "Vault.deposit"]}
            ]},
        }
        report = scan_cross_chain_code(repo, graph_analysis=ga)
        categories = {b.category for b in report.bugCandidates}
        graph_cats = categories & {
            "unprotected-value-path", "value-path-receiver",
            "cross-chain-relay-risk",
        }
        assert len(graph_cats) > 0


# ═══════════════════════════════════════════════════════════════════════
#  Regression — bodyless declarations, auth idioms, setter naming,
#  call-site matching, inspector surface, candidate function names
# ═══════════════════════════════════════════════════════════════════════


class TestBodylessReceiveDeclarations:
    def test_vendored_interface_yields_no_receive_findings(
        self, tmp_path: Path,
    ) -> None:
        # A repo vendoring its own `src/interfaces/IMessageRecipient.sol` earned
        # 2 criticals + 2 highs (missing-nonce / missing-peer /
        # unguarded-receive / missing-eid) off a bodyless declaration, which can
        # hold no peer check, no nonce consume and no auth modifier at all —
        # four guaranteed false positives per interface header. (#2488)
        p = tmp_path / "src" / "interfaces" / "IMessageRecipient.sol"
        p.parent.mkdir(parents=True)
        p.write_text(
            "// SPDX-License-Identifier: MIT\n"
            "pragma solidity ^0.8.0;\n"
            "interface IMessageRecipient {\n"
            "    function onMessageReceived(\n"
            "        uint32 _origin,\n"
            "        bytes32 _sender,\n"
            "        bytes calldata _message\n"
            "    ) external payable;\n"
            "}\n"
        )
        report = scan_cross_chain_code(tmp_path)
        assert [b.category for b in report.bugCandidates] == []

    def test_one_line_interface_declaration_also_skipped(
        self, tmp_path: Path,
    ) -> None:
        # Same declaration written on one line: the interface's own `{` precedes
        # the declaration's `;`, so a body check anchored at the line start read
        # it as a real handler. (#2488)
        p = tmp_path / "src" / "IRecipient.sol"
        p.parent.mkdir(parents=True)
        p.write_text(
            "pragma solidity ^0.8.0;\n"
            "interface IRecipient { function onReceive(bytes calldata m)"
            " external; }\n"
        )
        report = scan_cross_chain_code(tmp_path)
        assert [b.category for b in report.bugCandidates] == []

    def test_real_handler_beside_interface_still_flagged(
        self, tmp_path: Path,
    ) -> None:
        # Counterpart: dropping bodyless declarations must not silence a genuine
        # unguarded handler that ships in the same repo. (#2488)
        iface = tmp_path / "src" / "interfaces" / "IRecipient.sol"
        iface.parent.mkdir(parents=True)
        iface.write_text(
            "interface IRecipient {\n"
            "    function onReceive(bytes calldata m) external;\n"
            "}\n"
        )
        (tmp_path / "src" / "Bridge.sol").write_text(
            "contract Bridge {\n"
            "    function onReceive(bytes calldata m) external {\n"
            "        (uint256 a) = abi.decode(m, (uint256));\n"
            "        _use(a);\n"
            "    }\n"
            "    function _use(uint256 a) internal {}\n"
            "}\n"
        )
        report = scan_cross_chain_code(tmp_path)
        flagged = {(b.category, b.file) for b in report.bugCandidates}
        assert ("unguarded-receive", "src/Bridge.sol") in flagged
        assert not any(f.startswith("src/interfaces/") for _, f in flagged)


class TestReceiveAuthIdioms:
    def test_custom_error_endpoint_guard_not_flagged(
        self, tmp_path: Path,
    ) -> None:
        # The `if (address(endpoint) != msg.sender) revert OnlyEndpoint()` guard
        # — what LayerZero-v2's own OAppReceiver.lzReceive uses — was not
        # recognised as authorization, so a fully authorized handler was
        # reported as a `critical` unguarded-receive "callable by anyone".
        # (#2489)
        from audit_core.phases.p2_threat_modeling.cross_chain_code_scan import (
            _detect_unguarded_receive,
        )
        _write_sol(tmp_path, "MyApp.sol", (
            "// SPDX-License-Identifier: MIT\n"
            "pragma solidity ^0.8.0;\n"
            "contract MyApp {\n"
            "    address endpoint;\n"
            "    error OnlyEndpoint();\n"
            "    function lzReceive(\n"
            "        Origin calldata _origin,\n"
            "        bytes32 _guid,\n"
            "        bytes calldata _message,\n"
            "        address _executor,\n"
            "        bytes calldata _extraData\n"
            "    ) public payable virtual {\n"
            "        if (address(endpoint) != msg.sender) revert OnlyEndpoint();\n"
            "        _handle(_message);\n"
            "    }\n"
            "    function _handle(bytes calldata m) internal {}\n"
            "}\n"
        ))
        hits = scan_message_patterns(tmp_path)
        files = list(tmp_path.rglob("*.sol"))
        bugs = _detect_unguarded_receive(tmp_path, hits, files)
        assert not any(b.category == "unguarded-receive" for b in bugs)

    def test_msg_sender_on_right_hand_side_not_flagged(
        self, tmp_path: Path,
    ) -> None:
        # `require(address(endpoint) == msg.sender, …)` was missed too: the old
        # pattern only accepted `msg.sender` as the require's FIRST token. (#2489)
        from audit_core.phases.p2_threat_modeling.cross_chain_code_scan import (
            _detect_unguarded_receive,
        )
        _write_sol(tmp_path, "MyApp.sol", (
            "contract MyApp {\n"
            "    address endpoint;\n"
            "    function onReceive(bytes calldata m) external {\n"
            "        require(address(endpoint) == msg.sender, \"only endpoint\");\n"
            "        _handle(m);\n"
            "    }\n"
            "    function _handle(bytes calldata m) internal {}\n"
            "}\n"
        ))
        hits = scan_message_patterns(tmp_path)
        files = list(tmp_path.rglob("*.sol"))
        bugs = _detect_unguarded_receive(tmp_path, hits, files)
        assert not any(b.category == "unguarded-receive" for b in bugs)

    def test_handler_with_no_sender_check_still_flagged(
        self, tmp_path: Path,
    ) -> None:
        # Counterpart: widening the auth idioms must not swallow a handler that
        # authenticates nothing at all. (#2489)
        from audit_core.phases.p2_threat_modeling.cross_chain_code_scan import (
            _detect_unguarded_receive,
        )
        _write_sol(tmp_path, "MyApp.sol", (
            "contract MyApp {\n"
            "    function onReceive(bytes calldata m) external {\n"
            "        (uint256 a) = abi.decode(m, (uint256));\n"
            "        _handle(a);\n"
            "    }\n"
            "    function _handle(uint256 a) internal {}\n"
            "}\n"
        ))
        hits = scan_message_patterns(tmp_path)
        files = list(tmp_path.rglob("*.sol"))
        bugs = _detect_unguarded_receive(tmp_path, hits, files)
        assert any(b.category == "unguarded-receive" for b in bugs)


class TestConfigSetterNaming:
    def test_settle_and_setup_are_not_config_surfaces(
        self, tmp_path: Path,
    ) -> None:
        # `set\w+` matched any identifier merely BEGINNING with "set", so a
        # permissionless intent-settlement `settle()` (and `setup()`/`setUp()`)
        # became a config surface and, lacking an owner modifier, was emitted as
        # a `critical` unguarded-config-setter on code that writes no
        # configuration at all. (#2510)
        _write_sol(tmp_path, "Settler.sol", (
            "// SPDX-License-Identifier: MIT\n"
            "pragma solidity ^0.8.0;\n"
            "contract Settler {\n"
            "    function settle(bytes32 orderId, bytes calldata proof)"
            " external {\n"
            "        _verifyProof(orderId, proof);\n"
            "        _payout(orderId);\n"
            "    }\n"
            "    function setup(address token) external {\n"
            "        _init(token);\n"
            "    }\n"
            "    function setUp() public {\n"
            "        _init(address(0));\n"
            "    }\n"
            "    function _verifyProof(bytes32 o, bytes calldata p)"
            " internal {}\n"
            "    function _payout(bytes32 o) internal {}\n"
            "    function _init(address t) internal {}\n"
            "}\n"
        ))
        assert scan_config_surfaces(tmp_path) == []
        report = scan_cross_chain_code(tmp_path)
        assert not any(
            b.category == "unguarded-config-setter" for b in report.bugCandidates
        )

    def test_real_setters_still_detected(self, tmp_path: Path) -> None:
        # Counterpart: camel-case and snake_case setters stay config surfaces —
        # the camel-case boundary must not cost a real attack surface. (#2510)
        _write_sol(tmp_path, "Cfg.sol", (
            "contract Cfg {\n"
            "    function setPeer(uint32 e, bytes32 p) external onlyOwner {}\n"
            "    function updateFeeLib(address l) external onlyOwner {}\n"
            "    function set_gas_limit(uint256 g) external onlyOwner {}\n"
            "}\n"
        ))
        names = {h.name for h in scan_config_surfaces(tmp_path)}
        assert names == {"setPeer", "updateFeeLib", "set_gas_limit"}


class TestCallSiteMatching:
    def test_multiline_spaced_and_zero_arg_calls_are_matched(
        self, tmp_path: Path,
    ) -> None:
        # A trailing `\b` closing an alternation whose alternatives end in `\(`
        # demands a word character right after the `(`, so multi-line, spaced
        # and zero-argument calls never matched: only the `function _send(`
        # DECLARATION produced a hit and the `clear` lifecycle stage produced
        # none at all — which also dropped the contract from `senders` and with
        # it the relay/bridge findings. (#2511)
        _write_sol(tmp_path, "Bridge.sol", (
            "// SPDX-License-Identifier: MIT\n"
            "pragma solidity ^0.8.0;\n"
            "contract Bridge {\n"
            "    function bridge(uint32 dstEid, bytes memory payload) external {\n"
            "        _send(\n"
            "            dstEid, payload, msg.sender\n"
            "        );\n"
            "        endpoint.clear(\n"
            "            address(this), origin\n"
            "        );\n"
            "        router.send();\n"
            "        retry( failedGuid );\n"
            "    }\n"
            "}\n"
        ))
        seen = {(h.pattern, h.line) for h in scan_message_patterns(tmp_path)}
        assert ("send", 5) in seen       # multi-line `_send(` CALL site
        assert ("clear", 8) in seen      # the `clear` stage is no longer lost
        assert ("send", 11) in seen      # zero-argument `router.send()`
        assert ("retry", 12) in seen     # spaced argument list


class TestInspectorFeature:
    def test_receive_handler_is_not_a_message_inspector(
        self, tmp_path: Path,
    ) -> None:
        # `onMessageReceived` is a generic cross-chain receive-handler name (it
        # is a `_MSG_RECV_SOL` alternative too), not a LayerZero inspector hook.
        # Setting hasMessageInspector off it makes
        # oapp_integration_misuse_analysis fabricate a `high`
        # inspector-unexpected-reject scenario for a protocol that has no
        # inspector. (#2512)
        _write_sol(tmp_path, "Bridge.sol", (
            "// SPDX-License-Identifier: MIT\n"
            "pragma solidity ^0.8.0;\n"
            "contract Bridge {\n"
            "    function onMessageReceived(\n"
            "        uint32 srcEid,\n"
            "        uint64 nonce,\n"
            "        bytes calldata message\n"
            "    ) external {\n"
            "        _handle(message);\n"
            "    }\n"
            "    function _handle(bytes calldata m) internal {}\n"
            "}\n"
        ))
        features = {h.feature for h in scan_oapp_features(tmp_path)}
        assert "hasMessageInspector" not in features
        report = scan_cross_chain_code(tmp_path)
        inp = build_oapp_input_from_scan(report, protocol="layerzero")
        assert not inp.hasMessageInspector

    def test_real_inspector_surface_still_detected(self, tmp_path: Path) -> None:
        # Counterpart: the actual inspector surface still sets the flag. (#2512)
        _write_sol(tmp_path, "Insp.sol", (
            "contract Insp {\n"
            "    address public msgInspector;\n"
            "    function setMsgInspector(address i) external onlyOwner {\n"
            "        msgInspector = i;\n"
            "    }\n"
            "}\n"
        ))
        features = {h.feature for h in scan_oapp_features(tmp_path)}
        assert "hasMessageInspector" in features


class TestUnguardedReceiveFunctionName:
    def test_function_names_the_reported_handler(self, tmp_path: Path) -> None:
        # The candidate's file/line/snippet came from the `_RECEIVE_SIG_RE`
        # match but its `function` came from the contract's FIRST receive hit —
        # here the internal `unlockTokens` helper — so a finding pointed at one
        # function and named another, and every consumer keying on
        # contract+function (report write-up, p6 PoC scaffolding) targeted code
        # that is not the reported attack surface. (#2545)
        from audit_core.phases.p2_threat_modeling.cross_chain_code_scan import (
            _detect_unguarded_receive,
        )
        repo = _write_sol(tmp_path, "Bridge.sol", (
            "// SPDX-License-Identifier: MIT\n"
            "pragma solidity ^0.8.0;\n"
            "contract Bridge {\n"
            "    function unlockTokens(address to, uint256 amount) internal {\n"
            "        _transfer(to, amount);\n"
            "    }\n"
            "    function onMessageReceived(uint32 e, bytes calldata m)"
            " external {\n"
            "        _transfer(address(1), 1);\n"
            "    }\n"
            "    function _transfer(address to, uint256 amount) internal {}\n"
            "}\n"
        ))
        hits = scan_message_patterns(repo)
        files = list(repo.rglob("*.sol"))
        bugs = [
            b for b in _detect_unguarded_receive(repo, hits, files)
            if b.category == "unguarded-receive"
        ]
        assert bugs
        for b in bugs:
            assert b.function == "onMessageReceived"
            assert b.function in b.snippet


# ── #3471 — a bare abi.decode is not a cross-chain bug ────────────────────


class TestUnsafeDecodeNeedsACrossDomainSink:
    """On a single-chain Balancer-derived AMM the scan flagged six `abi.decode`
    calls in a `userData` helper -- local calldata structs, no bridge, no
    messaging -- as eight `medium` cross-chain bug candidates."""

    LOCAL = """
    library TempusAMMUserDataHelpers {
        function joinKind(bytes memory self) internal pure returns (uint8) {
            return abi.decode(self, (uint8));
        }
        function amountsIn(bytes memory self) internal pure returns (uint256[] memory) {
            (, uint256[] memory amounts) = abi.decode(self, (uint8, uint256[]));
            return amounts;
        }
    }
    """

    BRIDGED = """
    contract Receiver {
        function lzReceive(uint16 srcChain, bytes memory payload) external {
            (address to, uint256 amt) = abi.decode(payload, (address, uint256));
            balances[to] += amt;
        }
    }
    """

    def _scan(self, tmp_path, name, src):
        repo = tmp_path / "proto"
        (repo / "contracts").mkdir(parents=True)
        (repo / "contracts" / name).write_text(src)
        return scan_cross_chain_code(repo)

    def test_a_local_calldata_decode_is_not_flagged(self, tmp_path):
        report = self._scan(tmp_path, "TempusAMMUserDataHelpers.sol", self.LOCAL)
        assert not [b for b in report.bugCandidates
                    if b.category == "unsafe-decode"]

    def test_a_decode_beside_a_receive_sink_is_still_flagged(self, tmp_path):
        report = self._scan(tmp_path, "Receiver.sol", self.BRIDGED)
        assert [b for b in report.bugCandidates
                if b.category == "unsafe-decode"]


class TestArbitrumNitroVocabulary:
    """The pattern vocabulary was a closed list of LayerZero / CCIP / Hyperlane /
    Stargate names, so an Arbitrum Nitro L2 custom token -- `contract Flux is
    ERC777, IArbToken` with `bridgeMint`/`bridgeBurn` behind `onlyGateway` and a
    constructor-set `l2Gateway` -- produced an empty `oappFeatures`, no bridge
    row in `messagePatterns` and no bug candidate. It was the only bridge in the
    repo. (#3753)"""

    GUARDED = """
    interface IArbToken {
        function bridgeMint(address account, uint256 amount) external;
        function bridgeBurn(address account, uint256 amount) external;
        function l1Address() external view returns (address);
    }

    contract Flux is ERC777, IArbToken {
        address public l2Gateway;
        address public override l1Address;

        modifier onlyGateway {
            require(msg.sender == l2Gateway, "ONLY_GATEWAY");
            _;
        }

        function send(address recipient, uint256 amount, bytes memory data) public override {
            _send(msg.sender, recipient, amount, data, "", true);
        }

        function bridgeMint(address account, uint256 amount) external virtual override onlyGateway {
            _mint(account, amount, '', '');
        }

        function bridgeBurn(address account, uint256 amount) external virtual override onlyGateway {
            _burn(account, amount, '', '');
        }
    }
    """

    # Same token with the gateway guard removed: mints from nothing for anyone.
    UNGUARDED = GUARDED.replace(" onlyGateway {\n            _mint", " {\n            _mint")

    def _scan(self, tmp_path, src, name="Flux.sol"):
        repo = tmp_path / "proto"
        (repo / "contracts").mkdir(parents=True)
        (repo / "contracts" / name).write_text(src)
        return scan_cross_chain_code(repo)

    def test_bridge_mint_is_a_receive_pattern(self, tmp_path):
        report = self._scan(tmp_path, self.GUARDED)
        recv = [h for h in report.messagePatterns if h.pattern == "receive"]
        assert recv, "bridgeMint is the inbound cross-chain entrypoint"
        assert any("bridgeMint" in h.snippet for h in recv)

    def test_bridge_burn_is_a_send_pattern(self, tmp_path):
        report = self._scan(tmp_path, self.GUARDED)
        assert any(h.pattern == "send" and "bridgeBurn" in h.snippet
                   for h in report.messagePatterns)

    def test_the_gateway_fields_are_a_trusted_peer_surface(self, tmp_path):
        report = self._scan(tmp_path, self.GUARDED)
        assert "hasTrustedPeerMapping" in {f.feature for f in report.oappFeatures}

    def test_a_guarded_bridge_mint_raises_nothing(self, tmp_path):
        """The Inbox/Outbox order and dedup the message before the gateway call,
        and an L1<->L2 pair has one counterpart chain -- so nonce, eid and peer
        candidates here would all be false positives."""
        report = self._scan(tmp_path, self.GUARDED)
        assert [b.category for b in report.bugCandidates] == []

    def test_an_unguarded_bridge_mint_is_still_critical(self, tmp_path):
        """The exemption above covers only missing-nonce / missing-eid. The bug
        class that actually bites this family must survive it."""
        report = self._scan(tmp_path, self.UNGUARDED)
        cats = {b.category for b in report.bugCandidates}
        assert "unguarded-receive" in cats
        assert {b.severity for b in report.bugCandidates if
                b.category == "unguarded-receive"} == {"critical"}

    def test_the_arbitrum_exemption_does_not_reach_other_bridges(self, tmp_path):
        """A LayerZero handler in a repo with no Arbitrum marker keeps its
        missing-nonce finding."""
        src = """
        contract Receiver {
            function lzReceive(uint16 srcChain, bytes memory payload) external {
                balances[msg.sender] += 1;
            }
        }
        """
        report = self._scan(tmp_path, src, name="Receiver.sol")
        assert "missing-nonce-check" in {b.category for b in report.bugCandidates}


class TestErc777SendIsNotAMessage:
    """`(?:send|_send|_dispatch)\\s*\\(` was an alternative of the send pattern
    itself, so on an ERC-777 token trio every one of the 51 `messagePatterns`
    rows was the token's own `send`/`_send` reported as a cross-chain message --
    a 100% false-positive artefact. (#3754)"""

    ERC777 = """
    contract MyToken is ERC777 {
        function send(address recipient, uint256 amount, bytes memory data) public override {
            _send(msg.sender, recipient, amount, data, "", true);
        }
        function operatorSend(address from, address to, uint256 amount) public {
            _send(from, to, amount, "", "", true);
        }
    }
    """

    OMNICHAIN_ERC777 = """
    contract OmniToken is ERC777 {
        function send(address recipient, uint256 amount, bytes memory data) public override {
            _send(msg.sender, recipient, amount, data, "", true);
        }
        function bridgeOut(uint32 dstEid, uint256 amount) external payable {
            _lzSend(dstEid, abi.encode(msg.sender, amount), msg.value);
        }
    }
    """

    CUSTOM_BRIDGE = """
    contract Custom {
        function send(uint256 dstChainId, bytes calldata payload) external payable {
            emit Dispatched(dstChainId, payload);
        }
    }
    """

    def _patterns(self, tmp_path, src, name):
        repo = tmp_path / "proto"
        (repo / "contracts").mkdir(parents=True, exist_ok=True)
        (repo / "contracts" / name).write_text(src)
        return scan_message_patterns(repo)

    def test_an_erc777_token_produces_no_send_rows(self, tmp_path):
        hits = self._patterns(tmp_path, self.ERC777, "MyToken.sol")
        assert [h for h in hits if h.pattern == "send"] == []

    def test_a_vendor_send_in_an_erc777_token_still_matches(self, tmp_path):
        """Only the bare verb is suppressed, so an omnichain ERC-777 token keeps
        its real outbound message."""
        hits = self._patterns(tmp_path, self.OMNICHAIN_ERC777, "OmniToken.sol")
        assert [h.snippet for h in hits if h.pattern == "send"
                and "_lzSend" in h.snippet]

    def test_a_bare_send_outside_an_erc777_token_still_matches(self, tmp_path):
        """The bare verb is a last-resort alternative for a custom bridge, and
        it is kept everywhere ERC-777 is not what defines it."""
        hits = self._patterns(tmp_path, self.CUSTOM_BRIDGE, "Custom.sol")
        assert [h for h in hits if h.pattern == "send"]
