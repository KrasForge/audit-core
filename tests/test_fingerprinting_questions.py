"""Tests for Phase 1.4 — The 20 Fingerprinting Questions."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core.models import (
    AsyncBoundary,
    AttackSurface,
    AttackSurfaceEntry,
    Dependency,
    EncodingRisk,
    ErrorHandlingIssue,
    LifecycleState,
    TimingDependency,
)
from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
    _scan_file,
    build_async_boundaries,
    build_attack_surface_summary,
    build_encoding_risks,
    build_error_handling,
    build_lifecycle,
    build_timing_deps,
    count_answered,
    derive_invariants,
    detect_gaps,
    run_fingerprinting_questions,
)


# ── helpers ────────────────────────────────────────────────────────────────

def _write_sol(tmp_path: Path, name: str, content: str) -> Path:
    """Write a .sol file in src/ and return its path."""
    src = tmp_path / "src"
    src.mkdir(exist_ok=True)
    f = src / name
    f.write_text(content)
    return f


# ── Q5: Async boundary scanning ──────────────────────────────────────────

class TestAsyncBoundaries:
    def test_withdrawal_queue(self, tmp_path):
        f = _write_sol(tmp_path, "Vault.sol", """
            function requestWithdraw(uint256 amount) external {}
            function claimWithdrawal(uint256 id) external {}
        """)
        scan = _scan_file(f, "src/Vault.sol")
        assert len(scan.async_withdrawal) >= 1

    def test_bridge_message(self, tmp_path):
        f = _write_sol(tmp_path, "Bridge.sol", """
            function lzReceive(uint16 srcChainId, bytes calldata payload) external {}
            function ccipReceive(bytes calldata message) external {}
        """)
        scan = _scan_file(f, "src/Bridge.sol")
        assert len(scan.async_bridge) >= 2

    def test_epoch(self, tmp_path):
        f = _write_sol(tmp_path, "Staking.sol", """
            uint256 public currentEpoch;
            uint256 public epochDuration;
        """)
        scan = _scan_file(f, "src/Staking.sol")
        assert len(scan.async_epoch) >= 2

    def test_governance(self, tmp_path):
        f = _write_sol(tmp_path, "Gov.sol", """
            function propose(address[] targets) external {}
            function queue(uint256 proposalId) external {}
            function execute(uint256 proposalId) external {}
        """)
        scan = _scan_file(f, "src/Gov.sol")
        assert len(scan.async_governance) >= 3

    def test_vesting(self, tmp_path):
        f = _write_sol(tmp_path, "Vesting.sol", """
            uint256 public vestingDuration;
            uint256 public cliff;
        """)
        scan = _scan_file(f, "src/Vesting.sol")
        assert len(scan.async_vesting) >= 2

    def test_two_step(self, tmp_path):
        f = _write_sol(tmp_path, "Owned.sol", """
            address public pendingOwner;
            function acceptOwnership() external {}
        """)
        scan = _scan_file(f, "src/Owned.sol")
        assert len(scan.async_two_step) >= 1

    def test_build_groups(self, tmp_path):
        _write_sol(tmp_path, "V.sol", "function requestWithdraw() external {}")
        _write_sol(tmp_path, "B.sol", "function lzReceive() external {}")
        scans = [
            _scan_file(tmp_path / "src" / "V.sol", "src/V.sol"),
            _scan_file(tmp_path / "src" / "B.sol", "src/B.sol"),
        ]
        boundaries = build_async_boundaries(scans)
        patterns = {b.pattern for b in boundaries}
        assert "withdrawal-queue" in patterns
        assert "bridge-message" in patterns

    def test_no_async(self, tmp_path):
        f = _write_sol(tmp_path, "Simple.sol", "contract Simple {}")
        scan = _scan_file(f, "src/Simple.sol")
        scans = [scan]
        assert build_async_boundaries(scans) == []


# ── Q13: Lifecycle scanning ──────────────────────────────────────────────

class TestLifecycle:
    def test_pause(self, tmp_path):
        f = _write_sol(tmp_path, "Token.sol", """
            import "Pausable.sol";
            function pause() external onlyOwner { _pause(); }
            function unpause() external onlyOwner { _unpause(); }
        """)
        scan = _scan_file(f, "src/Token.sol")
        assert scan.has_pause

    def test_init(self, tmp_path):
        f = _write_sol(tmp_path, "Proxy.sol", """
            function initialize(address admin) external initializer {}
        """)
        scan = _scan_file(f, "src/Proxy.sol")
        assert scan.has_init

    def test_migration(self, tmp_path):
        f = _write_sol(tmp_path, "Vault.sol", """
            function migrate(address newVault) external onlyOwner {}
            function emergencyWithdraw() external {}
        """)
        scan = _scan_file(f, "src/Vault.sol")
        assert scan.has_migration

    def test_state_enum(self, tmp_path):
        f = _write_sol(tmp_path, "Pool.sol", """
            enum Status { Active, Paused, Deprecated }
        """)
        scan = _scan_file(f, "src/Pool.sol")
        assert "Active" in scan.state_enums
        assert "Paused" in scan.state_enums
        assert "Deprecated" in scan.state_enums

    def test_build_lifecycle(self, tmp_path):
        _write_sol(tmp_path, "A.sol", """
            function pause() external {} function unpause() external {}
            function initialize() external initializer {}
            function emergencyWithdraw() external {}
            enum State { Active, Paused, Migrating }
        """)
        scans = [_scan_file(tmp_path / "src" / "A.sol", "src/A.sol")]
        states = build_lifecycle(scans)
        state_names = [s.state for s in states]
        assert "Paused" in state_names
        assert any("Initialized" in s for s in state_names)
        assert any("Emergency" in s or "Migration" in s for s in state_names)


# ── Q14: Timing dependency scanning ─────────────────────────────────────

class TestTimingDeps:
    def test_timestamp(self, tmp_path):
        f = _write_sol(tmp_path, "Lock.sol", """
            require(block.timestamp >= unlockTime, "too early");
        """)
        scan = _scan_file(f, "src/Lock.sol")
        assert scan.has_timestamp

    def test_block_number(self, tmp_path):
        f = _write_sol(tmp_path, "Vote.sol", """
            uint256 snapshotBlock = block.number;
        """)
        scan = _scan_file(f, "src/Vote.sol")
        assert scan.has_block_number

    def test_deadline(self, tmp_path):
        f = _write_sol(tmp_path, "Swap.sol", """
            require(block.timestamp <= deadline, "expired");
        """)
        scan = _scan_file(f, "src/Swap.sol")
        assert "deadline" in scan.deadline_vars

    def test_cooldown(self, tmp_path):
        f = _write_sol(tmp_path, "Stake.sol", """
            uint256 public cooldown;
            uint256 public lockPeriod;
        """)
        scan = _scan_file(f, "src/Stake.sol")
        assert "cooldown" in scan.cooldown_vars
        assert "lockPeriod" in scan.cooldown_vars

    def test_interest(self, tmp_path):
        f = _write_sol(tmp_path, "Lend.sol", """
            function accrueInterest() public {}
            uint256 public lastAccrueTime;
        """)
        scan = _scan_file(f, "src/Lend.sol")
        assert "accrueInterest" in scan.interest_accrual

    def test_oracle_staleness(self, tmp_path):
        f = _write_sol(tmp_path, "Price.sol", """
            (, , , uint256 updatedAt, ) = feed.latestRoundData();
            require(block.timestamp - updatedAt < staleness);
        """)
        scan = _scan_file(f, "src/Price.sol")
        assert "updatedAt" in scan.oracle_staleness

    def test_build_timing(self, tmp_path):
        _write_sol(tmp_path, "A.sol", "require(block.timestamp > deadline);")
        _write_sol(tmp_path, "B.sol", "uint256 x = block.number; uint256 cooldown;")
        scans = [
            _scan_file(tmp_path / "src" / "A.sol", "src/A.sol"),
            _scan_file(tmp_path / "src" / "B.sol", "src/B.sol"),
        ]
        deps = build_timing_deps(scans)
        patterns = {d.pattern for d in deps}
        assert "block.timestamp" in patterns
        assert "block.number" in patterns
        assert "deadline/expiry" in patterns
        assert "cooldown/lock" in patterns


# ── Q16: Invariant derivation ───────────────────────────────────────────

class TestInvariants:
    def test_solvency(self, tmp_path):
        f = _write_sol(tmp_path, "Vault.sol", """
            function totalAssets() public returns (uint256) {}
            function totalDebt() public returns (uint256) {}
            uint256 public totalSupply;
        """)
        scans = [_scan_file(f, "src/Vault.sol")]
        invs = derive_invariants(scans, {}, {})
        assert any("totalAssets" in i and "totalDebt" in i for i in invs)
        assert any("totalSupply" in i for i in invs)

    def test_share_roundtrip(self, tmp_path):
        f = _write_sol(tmp_path, "Vault.sol", """
            function convertToShares(uint256 assets) public view returns (uint256) {}
            function convertToAssets(uint256 shares) public view returns (uint256) {}
        """)
        scans = [_scan_file(f, "src/Vault.sol")]
        invs = derive_invariants(scans, {}, {})
        assert any("round-trip" in i for i in invs)

    def test_erc4626(self, tmp_path):
        f = _write_sol(tmp_path, "V.sol", "uint256 totalSupply;")
        scans = [_scan_file(f, "src/V.sol")]
        invs = derive_invariants(scans, {}, {"accountingModel": "ERC-4626 vault"})
        assert any("totalSupply == 0" in i for i in invs)

    def test_upgrade(self, tmp_path):
        f = _write_sol(tmp_path, "V.sol", "contract V {}")
        scans = [_scan_file(f, "src/V.sol")]
        invs = derive_invariants(scans, {"upgradeModel": "UUPS"}, {})
        assert any("upgrade" in i for i in invs)

    def test_pause_invariants(self, tmp_path):
        f = _write_sol(tmp_path, "V.sol", """
            function pause() external onlyOwner { _pause(); }
        """)
        scans = [_scan_file(f, "src/V.sol")]
        invs = derive_invariants(scans, {}, {})
        assert any("paused" in i.lower() for i in invs)

    def test_empty(self, tmp_path):
        f = _write_sol(tmp_path, "V.sol", "contract V {}")
        scans = [_scan_file(f, "src/V.sol")]
        invs = derive_invariants(scans, {}, {})
        assert invs == []


# ── Q17: Error handling ─────────────────────────────────────────────────

class TestErrorHandling:
    def test_empty_catch(self, tmp_path):
        f = _write_sol(tmp_path, "Safe.sol", """
            try target.foo() {} catch () {}
        """)
        scan = _scan_file(f, "src/Safe.sol")
        assert scan.empty_catches >= 1

    def test_low_level_call(self, tmp_path):
        f = _write_sol(tmp_path, "Sender.sol", """
            (bool ok, ) = target.call{value: 1 ether}("");
            target.delegatecall(data);
        """)
        scan = _scan_file(f, "src/Sender.sol")
        assert scan.low_level_calls >= 2

    def test_unchecked_return(self, tmp_path):
        f = _write_sol(tmp_path, "X.sol", """
            payable(user).transfer(amount);
            user.send(amount);
        """)
        scan = _scan_file(f, "src/X.sol")
        assert scan.unchecked_returns >= 2

    def test_try_catch(self, tmp_path):
        f = _write_sol(tmp_path, "Y.sol", """
            try oracle.getPrice() returns (uint256 price) {
                return price;
            } catch { revert(); }
        """)
        scan = _scan_file(f, "src/Y.sol")
        assert scan.try_catch_count >= 1

    def test_fallback_receive(self, tmp_path):
        f = _write_sol(tmp_path, "Z.sol", """
            fallback() external payable {}
            receive() external payable {}
        """)
        scan = _scan_file(f, "src/Z.sol")
        assert scan.has_fallback
        assert scan.has_receive

    def test_build_error_handling(self, tmp_path):
        _write_sol(tmp_path, "A.sol", """
            try x.foo() {} catch () {}
            (bool ok,) = y.call("");
            payable(z).transfer(1);
            fallback() external {}
        """)
        scans = [_scan_file(tmp_path / "src" / "A.sol", "src/A.sol")]
        issues = build_error_handling(scans)
        patterns = {i.pattern for i in issues}
        assert any("empty catch" in p for p in patterns)
        assert any("low-level" in p for p in patterns)
        assert any("unchecked" in p for p in patterns)
        assert any("fallback" in p for p in patterns)


# ── Q18: Encoding risks ─────────────────────────────────────────────────

class TestEncodingRisks:
    def test_encode_packed(self, tmp_path):
        f = _write_sol(tmp_path, "Hash.sol", """
            bytes32 h = keccak256(abi.encodePacked(a, b));
        """)
        scan = _scan_file(f, "src/Hash.sol")
        assert scan.encode_packed >= 1

    def test_abi_decode(self, tmp_path):
        f = _write_sol(tmp_path, "Dec.sol", """
            (uint256 x, address y) = abi.decode(data, (uint256, address));
        """)
        scan = _scan_file(f, "src/Dec.sol")
        assert scan.abi_decode >= 1

    def test_calldata_slice(self, tmp_path):
        f = _write_sol(tmp_path, "Meta.sol", """
            address sender = address(bytes20(msg.data[msg.data.length - 20:]));
        """)
        scan = _scan_file(f, "src/Meta.sol")
        assert scan.calldata_slice >= 1

    def test_merkle(self, tmp_path):
        f = _write_sol(tmp_path, "Claim.sol", """
            require(MerkleProof.verify(proof, merkleRoot, leaf));
        """)
        scan = _scan_file(f, "src/Claim.sol")
        assert scan.has_merkle

    def test_eip712(self, tmp_path):
        f = _write_sol(tmp_path, "Permit.sol", """
            bytes32 public DOMAIN_SEPARATOR;
            function _hashTypedDataV4(bytes32 structHash) internal view returns (bytes32) {}
        """)
        scan = _scan_file(f, "src/Permit.sol")
        assert scan.has_eip712

    def test_multicall(self, tmp_path):
        f = _write_sol(tmp_path, "Multi.sol", """
            function multicall(bytes[] calldata data) external returns (bytes[] memory) {}
        """)
        scan = _scan_file(f, "src/Multi.sol")
        assert scan.has_multicall

    def test_build_encoding_risks(self, tmp_path):
        _write_sol(tmp_path, "A.sol", """
            abi.encodePacked(x);
            abi.decode(data, (uint256));
            MerkleProof.verify(proof, root, leaf);
            DOMAIN_SEPARATOR;
            multicall(data);
        """)
        scans = [_scan_file(tmp_path / "src" / "A.sol", "src/A.sol")]
        risks = build_encoding_risks(scans)
        patterns = {r.pattern for r in risks}
        assert any("encodePacked" in p for p in patterns)
        assert any("decode" in p for p in patterns)
        assert any("Merkle" in p for p in patterns)
        assert any("EIP-712" in p for p in patterns)
        assert any("multicall" in p for p in patterns)


# ── Gap detection ────────────────────────────────────────────────────────

class TestGapDetection:
    def test_all_gaps(self):
        gaps = detect_gaps({}, {}, {})
        assert len(gaps) >= 10
        assert any("Q1" in g for g in gaps)
        assert any("Q2" in g for g in gaps)
        assert any("Q10" in g for g in gaps)

    def test_no_gaps(self):
        fp = {
            "category": "vault",
            "compositionModel": "hooks",
            "upgradeModel": "UUPS",
            "unusualPatterns": ["custom math"],
        }
        actors = {
            "trustBoundaries": ["admin → protocol"],
            "authModel": "Ownable",
        }
        vf = {
            "valueCustody": {"direct": ["Vault.sol"]},
            "accountingModel": "shares",
            "tokenSurface": {"erc20s": ["USDC"]},
            "mevExposure": {"sandwichTargets": ["swap"]},
            "roundingStrategy": {"direction": "down"},
            "economicParams": {"feeRates": ["0.3%"]},
        }
        gaps = detect_gaps(fp, actors, vf)
        assert gaps == []

    def test_partial_gaps(self):
        fp = {"category": "vault"}
        gaps = detect_gaps(fp, {}, {})
        assert not any(g.startswith("Q1:") for g in gaps)
        assert any("Q3" in g for g in gaps)


# ── Q20: Attack surface summary ─────────────────────────────────────────

class TestAttackSurfaceSummary:
    def test_complex_files(self, tmp_path):
        f = _write_sol(tmp_path, "Big.sol", "\n".join(
            [f"// line {i}" for i in range(200)]
            + ["(bool ok,) = target.call('');"] * 5
        ))
        scans = [_scan_file(f, "src/Big.sol")]
        entries = build_attack_surface_summary(scans, {}, {}, {})
        assert len(entries) >= 1
        assert entries[0].target == "src/Big.sol"

    def test_trust_boundaries(self, tmp_path):
        f = _write_sol(tmp_path, "A.sol", "contract A {}")
        scans = [_scan_file(f, "src/A.sol")]
        actors = {"trustBoundaries": ["admin → protocol", "user → contract"]}
        entries = build_attack_surface_summary(scans, {}, actors, {})
        tb_entry = [e for e in entries if e.target == "trust-boundaries"]
        assert len(tb_entry) == 1

    def test_value_custody(self, tmp_path):
        f = _write_sol(tmp_path, "A.sol", "contract A {}")
        scans = [_scan_file(f, "src/A.sol")]
        vf = {"valueCustody": {"direct": ["src/Vault.sol"]}}
        entries = build_attack_surface_summary(scans, {}, {}, vf)
        custody_entries = [e for e in entries if "Vault" in e.target]
        assert len(custody_entries) >= 1

    def test_untested(self, tmp_path):
        f = _write_sol(tmp_path, "A.sol", "contract A {}")
        scans = [_scan_file(f, "src/A.sol")]
        fp = {"testScan": {"untestedPaths": ["src/Critical.sol"]}}
        entries = build_attack_surface_summary(scans, fp, {}, {})
        untested = [e for e in entries if "Critical" in e.target]
        assert len(untested) >= 1

    def test_empty(self, tmp_path):
        entries = build_attack_surface_summary([], {}, {}, {})
        assert entries == []


# ── Count answered ───────────────────────────────────────────────────────

class TestCountAnswered:
    def test_zero(self):
        as_ = AttackSurface()
        count = count_answered({}, {}, {}, as_)
        assert count == 0

    def test_full(self):
        fp = {
            "category": "vault",
            "compositionModel": "hooks",
            "upgradeModel": "UUPS",
            "unusualPatterns": ["x"],
            "dependencies": [{"name": "OZ"}],
        }
        actors = {
            "trustBoundaries": ["a"],
            "authModel": "Ownable",
        }
        vf = {
            "valueCustody": {"direct": ["V.sol"]},
            "accountingModel": "shares",
            "tokenSurface": {"erc20s": ["USDC"]},
            "mevExposure": {"sandwichTargets": ["swap"]},
            "roundingStrategy": {"direction": "down"},
            "economicParams": {"feeRates": ["0.3%"]},
        }
        as_ = AttackSurface(
            dependencies=[Dependency(name="OZ")],
            asyncBoundaries=[AsyncBoundary(pattern="bridge")],
            lifecycle=[LifecycleState(state="Active")],
            timingDeps=[TimingDependency(pattern="timestamp")],
            invariants=["solvency"],
            errorHandling=[ErrorHandlingIssue(pattern="try/catch")],
            encodingRisks=[EncodingRisk(pattern="decode")],
            attackSurface=[AttackSurfaceEntry(target="Vault.sol")],
        )
        count = count_answered(fp, actors, vf, as_)
        assert count == 20

    def test_partial(self):
        fp = {"category": "vault"}
        as_ = AttackSurface(invariants=["solvency"])
        count = count_answered(fp, {}, {}, as_)
        assert count == 2  # Q1 + Q16


# ── Full orchestration ──────────────────────────────────────────────────

class TestRunFingerprintingQuestions:
    def test_empty_repo(self, tmp_path):
        result = run_fingerprinting_questions(
            tmp_path, scope={}, fingerprint={}, actors={}, value_flow={},
        )
        assert isinstance(result, AttackSurface)
        assert result.questionsAnswered >= 0
        assert len(result.gaps) > 0

    def test_with_source_files(self, tmp_path):
        _write_sol(tmp_path, "Vault.sol", """
            function deposit(uint256 amount) external whenNotPaused {}
            function withdraw(uint256 shares) external {}
            function initialize(address admin) external initializer {}
            function emergencyWithdraw() external onlyOwner {}
            uint256 public totalAssets;
            uint256 public totalSupply;
            function convertToShares(uint256 a) public view returns (uint256) {}
            function convertToAssets(uint256 s) public view returns (uint256) {}
            require(block.timestamp >= deadline, "expired");
            uint256 public cooldown;
            (bool ok,) = target.call{value: 1 ether}("");
            abi.encodePacked(a, b);
            abi.decode(data, (uint256));
        """)
        result = run_fingerprinting_questions(
            tmp_path, scope={}, fingerprint={}, actors={}, value_flow={},
        )
        # Q5: no async detected (no withdrawal queue / bridge etc in this example)
        # Q13: lifecycle (pause + init + emergency)
        assert len(result.lifecycle) >= 2
        # Q14: timing (timestamp, deadline, cooldown)
        assert len(result.timingDeps) >= 2
        # Q16: invariants (totalAssets, totalSupply, convertToShares)
        assert len(result.invariants) >= 2
        # Q17: error handling (low-level call)
        assert len(result.errorHandling) >= 1
        # Q18: encoding (encodePacked, decode)
        assert len(result.encodingRisks) >= 2

    def test_with_prior_data(self, tmp_path):
        _write_sol(tmp_path, "Simple.sol", "contract Simple {}")
        fp = {
            "category": "vault",
            "dependencies": [
                {"name": "OpenZeppelin", "type": "library", "files": ["oz.sol"], "bugFamilies": ["reentrancy"]},
            ],
        }
        actors = {"trustBoundaries": ["admin → protocol"], "authModel": "Ownable"}
        vf = {
            "valueCustody": {"direct": ["Vault.sol"]},
            "accountingModel": "shares",
            "tokenSurface": {"erc20s": ["USDC"], "nativeEth": False},
            "mevExposure": {"sandwichTargets": ["swap"]},
            "roundingStrategy": {"direction": "down"},
            "economicParams": {"feeRates": ["0.3%"]},
        }
        result = run_fingerprinting_questions(
            tmp_path, scope={}, fingerprint=fp, actors=actors, value_flow=vf,
        )
        # Dependencies copied from fingerprint
        assert len(result.dependencies) == 1
        assert result.dependencies[0].name == "OpenZeppelin"
        # Fewer gaps since prior data exists
        assert not any(g.startswith("Q1:") for g in result.gaps)
        assert not any(g.startswith("Q3:") for g in result.gaps)

    def test_raw_output_saved(self, tmp_path):
        _write_sol(tmp_path, "V.sol", "contract V {}")
        out = tmp_path / "output"
        run_fingerprinting_questions(
            tmp_path, scope={}, fingerprint={}, actors={}, value_flow={},
            output_dir=out,
        )
        raw = out / "raw"
        assert (raw / "fingerprinting-questions.txt").exists()
        content = (raw / "fingerprinting-questions.txt").read_text()
        assert "Phase 1.4" in content
        assert "Questions answered" in content

    def test_attack_surface_from_complex(self, tmp_path):
        """Complex files appear in attack surface summary."""
        lines = [f"// line {i}" for i in range(300)]
        lines.extend([
            "(bool ok,) = a.call('');",
            "(bool ok2,) = b.call('');",
            "(bool ok3,) = c.call('');",
        ])
        _write_sol(tmp_path, "Complex.sol", "\n".join(lines))
        result = run_fingerprinting_questions(
            tmp_path, scope={}, fingerprint={}, actors={}, value_flow={},
        )
        targets = [e.target for e in result.attackSurface]
        assert any("Complex" in t for t in targets)

    def test_questions_count_with_full(self, tmp_path):
        _write_sol(tmp_path, "Full.sol", """
            function requestWithdraw() external {}
            function pause() external {}
            function initialize() external {}
            require(block.timestamp > x);
            uint256 totalAssets;
            uint256 totalSupply;
            try x.foo() {} catch () {}
            (bool ok,) = y.call("");
            abi.encodePacked(a);
        """)
        fp = {
            "category": "vault",
            "compositionModel": "hooks",
            "upgradeModel": "UUPS",
            "unusualPatterns": ["x"],
            "dependencies": [{"name": "OZ"}],
        }
        actors = {"trustBoundaries": ["a"], "authModel": "Ownable"}
        vf = {
            "valueCustody": {"direct": ["V.sol"]},
            "accountingModel": "shares",
            "tokenSurface": {"erc20s": ["USDC"]},
            "mevExposure": {"sandwichTargets": ["swap"]},
            "roundingStrategy": {"direction": "down"},
            "economicParams": {"feeRates": ["0.3%"]},
        }
        result = run_fingerprinting_questions(
            tmp_path, scope={}, fingerprint=fp, actors=actors, value_flow=vf,
        )
        assert result.questionsAnswered >= 15

    def test_defi_protocol(self, tmp_path):
        """Full DeFi protocol with async, timing, encoding, errors."""
        _write_sol(tmp_path, "Pool.sol", """
            enum PoolState { Active, Paused, Deprecated }
            function initialize(address admin) external initializer {}
            function pause() external onlyOwner {}
            function requestWithdraw(uint256 amount) external {}
            function claimWithdrawal(uint256 id) external {}
            require(block.timestamp >= deadline, "too early");
            uint256 public cooldown;
            uint256 public lastAccrueTime;
            function accrueInterest() public {}
            (, , , uint256 updatedAt, ) = feed.latestRoundData();
            uint256 totalAssets;
            uint256 totalDebt;
            uint256 totalSupply;
            function convertToShares(uint256 a) public view {}
            function convertToAssets(uint256 s) public view {}
            try oracle.getPrice() {} catch () {}
            (bool ok,) = target.call{value: 1}("");
            payable(user).transfer(amount);
            fallback() external payable {}
            receive() external payable {}
            abi.encodePacked(addr, amount);
            abi.decode(data, (uint256));
            address sender = address(bytes20(msg.data[msg.data.length - 20:]));
            MerkleProof.verify(proof, merkleRoot, leaf);
            bytes32 public DOMAIN_SEPARATOR;
            function multicall(bytes[] data) external {}
        """)
        result = run_fingerprinting_questions(
            tmp_path, scope={}, fingerprint={}, actors={}, value_flow={},
        )
        # Q5: withdrawal queue
        assert len(result.asyncBoundaries) >= 1
        # Q13: lifecycle (pause, init, enum states, emergency)
        assert len(result.lifecycle) >= 3
        # Q14: timing (timestamp, deadline, cooldown, interest, oracle)
        assert len(result.timingDeps) >= 4
        # Q16: invariants
        assert len(result.invariants) >= 3
        # Q17: error handling
        assert len(result.errorHandling) >= 4
        # Q18: encoding
        assert len(result.encodingRisks) >= 5
        # Q20: attack surface
        assert len(result.attackSurface) >= 1
