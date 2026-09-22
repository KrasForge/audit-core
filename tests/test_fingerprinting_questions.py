from __future__ import annotations


class TestGovernanceVoting:
    def test_snapshot_at_creation(self, tmp_path):
        f = _write_sol(tmp_path, "Gov.sol", """
            uint256 public snapshot = block.number;
        """)
        scan = _scan_file(f, "src/Gov.sol")
        assert scan.gov_snapshot_at_creation
        risks = build_governance_risks([scan])
        assert any("snapshot at creation" in r.pattern for r in risks)

    def test_snapshot_future(self, tmp_path):
        # A future-block snapshot is a *mitigation*; it is no longer emitted as
        # a risk because everything build_governance_risks returns is folded
        # into encodingRisks and re-labelled by Phase 2. (#2843)
        f = _write_sol(tmp_path, "Gov.sol", """
            uint256 public snapshotBlock;
        """)
        scan = _scan_file(f, "src/Gov.sol")
        assert scan.gov_snapshot_future
        risks = build_governance_risks([scan])
        assert not any("snapshot" in r.pattern for r in risks)

    def test_quorum_totalsupply(self, tmp_path):
        f = _write_sol(tmp_path, "Gov.sol", """
            uint256 public quorum = totalSupply();
        """)
        scan = _scan_file(f, "src/Gov.sol")
        assert scan.gov_quorum_totalsupply
        risks = build_governance_risks([scan])
        assert any("Quorum based on totalSupply" in r.pattern for r in risks)

    def test_quorum_snapshot(self, tmp_path):
        f = _write_sol(tmp_path, "Gov.sol", """
            uint256 public quorum = snapshotTotalSupply;
        """)
        scan = _scan_file(f, "src/Gov.sol")
        assert scan.gov_quorum_snapshot
        risks = build_governance_risks([scan])
        # Snapshot-based quorum is the mitigated form — not a risk entry. (#2843)
        assert not any("Quorum" in r.pattern for r in risks)

    def test_execute_no_timelock(self, tmp_path):
        # 10.4 now needs a governance construct in the same file, so the fixture
        # carries a vote function alongside the execute entrypoint. (#2824)
        f = _write_sol(tmp_path, "Gov.sol", """
            function castVote(uint256 proposalId, uint8 support) public {}
            function executeProposal(address target) public {}
        """)
        scan = _scan_file(f, "src/Gov.sol")
        assert scan.gov_has_execute
        assert not scan.gov_has_timelock
        risks = build_governance_risks([scan])
        assert any("without timelock" in r.pattern for r in risks)

    def test_execute_with_timelock(self, tmp_path):
        f = _write_sol(tmp_path, "Gov.sol", """
            function castVote(uint256 proposalId, uint8 support) public {}
            function execute(uint256 proposalId) public {}
            TimelockController public timelock;
        """)
        scan = _scan_file(f, "src/Gov.sol")
        assert scan.gov_has_execute
        assert scan.gov_has_timelock
        risks = build_governance_risks([scan])
        # The "delay present" mitigation is no longer emitted as a risk. (#2843)
        assert not any("timelock" in r.pattern for r in risks)

    def test_delegate_and_direct(self, tmp_path):
        f = _write_sol(tmp_path, "Gov.sol", """
            function delegate(address to) public {}
            function castVote(uint256 proposalId) public {}
        """)
        scan = _scan_file(f, "src/Gov.sol")
        assert scan.gov_has_delegate
        assert scan.gov_has_vote
        risks = build_governance_risks([scan])
        assert any("double-count" in r.pattern for r in risks)

    def test_vote_only_no_double_count(self, tmp_path):
        f = _write_sol(tmp_path, "Gov.sol", """
            function castVote(uint256 proposalId) public {}
        """)
        scan = _scan_file(f, "src/Gov.sol")
        assert scan.gov_has_vote
        assert not scan.gov_has_delegate
        risks = build_governance_risks([scan])
        assert not any("double-count" in r.pattern for r in risks)

    def test_cross_chain_vote(self, tmp_path):
        f = _write_sol(tmp_path, "Gov.sol", """
            function crossChainVote(bytes calldata data) public {}
        """)

        scan = _scan_file(f, "src/Gov.sol")
        assert scan.gov_cross_chain_vote
        risks = build_governance_risks([scan])
        assert any("Cross-chain vote aggregation" in r.pattern for r in risks)


class TestBridgeRisks:
    def test_receiver_no_src_check(self, tmp_path):
        """11.3: Bridge receiver without source chain verification."""
        f = _write_sol(tmp_path, "Bridge.sol", """
            function _lzReceive(bytes calldata payload) internal {}
        """)
        scan = _scan_file(f, "src/Bridge.sol")
        assert scan.bridge_has_receiver
        assert not scan.bridge_has_src_check
        risks = build_bridge_risks([scan])
        assert any("without source chain" in r.pattern for r in risks)

    def test_receiver_with_src_check(self, tmp_path):
        """11.3: Bridge receiver with proper source verification."""
        f = _write_sol(tmp_path, "Bridge.sol", """
            function _lzReceive(bytes calldata payload) internal {
                require(isTrustedRemote(srcChainId, _srcAddress));
            }
        """)
        scan = _scan_file(f, "src/Bridge.sol")
        assert scan.bridge_has_receiver
        assert scan.bridge_has_src_check
        risks = build_bridge_risks([scan])
        # A verified receiver is a mitigation, not a risk entry. (#2843)
        assert not any("source chain" in r.pattern for r in risks)

    def test_nonce_no_retry(self, tmp_path):
        """11.5: Sequential nonce without non-blocking/retry pattern.

        The fixture carries a real bridge receiver — 11.5 is now gated on one,
        so a bare nonce mapping is not enough to fire. (#2830)
        """
        f = _write_sol(tmp_path, "Bridge.sol", """
            mapping(uint16 => uint64) public inboundNonce;
            function _lzReceive(uint16 srcChain, uint64 nonce) internal {
                require(nonce == inboundNonce[srcChain] + 1);
                inboundNonce[srcChain]++;
            }
        """)
        scan = _scan_file(f, "src/Bridge.sol")
        assert scan.bridge_has_receiver
        assert scan.bridge_has_nonce_seq
        assert not scan.bridge_has_nonblocking
        risks = build_bridge_risks([scan])
        assert any("message drop risk" in r.pattern for r in risks)

    def test_nonce_with_retry(self, tmp_path):
        """11.5: Sequential nonce with non-blocking/retry mitigation."""
        f = _write_sol(tmp_path, "Bridge.sol", """
            mapping(uint16 => uint64) public inboundNonce;
            mapping(bytes32 => bytes) public failedMessages;
            function nonblockingLzReceive(uint16 srcChain, bytes calldata payload) external {
                inboundNonce[srcChain]++;
            }
            function retryMessage(bytes32 key) external {}
        """)
        scan = _scan_file(f, "src/Bridge.sol")
        assert scan.bridge_has_nonce_seq
        assert scan.bridge_has_nonblocking
        risks = build_bridge_risks([scan])
        # The retry mitigation is no longer emitted as a risk. (#2843)
        assert not any("non-blocking/retry" in r.pattern for r in risks)
        assert not any("message drop risk" in r.pattern for r in risks)

    def test_no_bridge_no_risks(self, tmp_path):
        """Non-bridge contract should produce no bridge risks."""
        f = _write_sol(tmp_path, "Token.sol", """
            function transfer(address to, uint256 amount) public {}
        """)
        scan = _scan_file(f, "src/Token.sol")
        assert not scan.bridge_has_receiver
        risks = build_bridge_risks([scan])
        assert len(risks) == 0


class TestFlashLoanRisks:
    def test_flash_mint_with_supply_invariant(self, tmp_path):
        """12.2: Flash mint + totalSupply invariant in the SAME file = inflation
        risk. #1766: correlation is per-file, so both signals must co-locate."""
        f1 = _write_sol(tmp_path, "FlashLender.sol", """
            function flashMint(address token, uint256 amount) external {
                require(totalSupply() > minQuorum);
            }
            function maxFlashLoan(address token) external view returns (uint256) {}
        """)
        s1 = _scan_file(f1, "src/FlashLender.sol")
        assert s1.flash_has_mint
        assert s1.flash_has_supply_invariant
        risks = build_flash_loan_risks([s1])
        assert any("inflation manipulation" in r.pattern for r in risks)

    def test_flash_mint_no_invariant(self, tmp_path):
        """12.2: Flash mint present but no totalSupply invariant."""
        f = _write_sol(tmp_path, "FlashLender.sol", """
            function flashLoan(address receiver, uint256 amount) external {}
        """)
        scan = _scan_file(f, "src/FlashLender.sol")
        assert scan.flash_has_mint
        assert not scan.flash_has_supply_invariant
        risks = build_flash_loan_risks([scan])
        assert any("capability present" in r.pattern for r in risks)
        assert not any("inflation" in r.pattern for r in risks)

    def test_flash_fee_zero(self, tmp_path):
        """12.4: Flash fee returns zero — no-cost flash loan."""
        f = _write_sol(tmp_path, "FlashLender.sol", """
            function flashFee(address token, uint256 amount) external view returns (uint256) {
                return 0;
            }
        """)
        scan = _scan_file(f, "src/FlashLender.sol")
        assert scan.flash_fee_zero
        risks = build_flash_loan_risks([scan])
        assert any("fee returns zero" in r.pattern for r in risks)

    def test_flash_fee_nonzero(self, tmp_path):
        """12.4: Flash fee present and non-zero."""
        f = _write_sol(tmp_path, "FlashLender.sol", """
            function flashFee(address token, uint256 amount) external view returns (uint256) {
                return amount * 9 / 10000;
            }
        """)
        scan = _scan_file(f, "src/FlashLender.sol")
        assert scan.flash_has_fee_func
        assert not scan.flash_fee_zero
        risks = build_flash_loan_risks([scan])
        # A non-zero fee is a mitigation, not a risk entry. (#2843)
        assert not any("fee" in r.pattern for r in risks)

    def test_no_flash_no_risks(self, tmp_path):
        """Non-flash-loan contract produces no flash loan risks."""
        f = _write_sol(tmp_path, "Token.sol", """
            function transfer(address to, uint256 amount) public {}
        """)
        scan = _scan_file(f, "src/Token.sol")
        assert not scan.flash_has_mint
        risks = build_flash_loan_risks([scan])
        assert len(risks) == 0


class TestEvmLevelRisks:
    def test_selfdestruct(self, tmp_path):
        """13.4: Detect selfdestruct usage (deprecated post-EIP-6780)."""
        f = _write_sol(tmp_path, "Killable.sol", """
            function destroy() public {
                selfdestruct(payable(owner));
            }
        """)
        scan = _scan_file(f, "src/Killable.sol")
        assert scan.evm_has_selfdestruct
        risks = build_evm_risks([scan])
        assert any("selfdestruct" in r.pattern and "EIP-6780" in r.pattern for r in risks)

    def test_no_selfdestruct(self, tmp_path):
        """13.4: No selfdestruct — no risk."""
        f = _write_sol(tmp_path, "Safe.sol", """
            function withdraw() public { payable(owner).transfer(address(this).balance); }
        """)
        scan = _scan_file(f, "src/Safe.sol")
        assert not scan.evm_has_selfdestruct
        risks = build_evm_risks([scan])
        assert not any("selfdestruct" in r.pattern for r in risks)

    def test_extcodesize_check(self, tmp_path):
        """13.5: Detect extcodesize == 0 as EOA check (bypassable)."""
        f = _write_sol(tmp_path, "Guard.sol", """
            modifier onlyEOA(address a) {
                uint256 size;
                assembly { size := extcodesize(a) }
                require(extcodesize(a) == 0, "no contracts");
                _;
            }
        """)
        scan = _scan_file(f, "src/Guard.sol")
        assert scan.evm_extcodesize_check
        risks = build_evm_risks([scan])
        assert any("bypassable in constructor" in r.pattern for r in risks)

    def test_code_length_check(self, tmp_path):
        """13.5: Detect addr.code.length == 0 variant."""
        f = _write_sol(tmp_path, "Guard2.sol", """
            require(msg.sender.code.length == 0, "no contracts");
        """)
        scan = _scan_file(f, "src/Guard2.sol")
        assert scan.evm_extcodesize_check

    def test_isContract_check(self, tmp_path):
        """13.5: Detect isContract() call."""
        f = _write_sol(tmp_path, "Guard3.sol", """
            require(!Address.isContract(msg.sender));
        """)
        scan = _scan_file(f, "src/Guard3.sol")
        assert scan.evm_extcodesize_check

    def test_msg_value_in_loop(self, tmp_path):
        """13.6: Detect msg.value reuse inside a loop."""
        f = _write_sol(tmp_path, "Batch.sol", """
            function batchMint(uint256 count) external payable {
                for (uint256 i = 0; i < count; i++) {
                    require(msg.value >= price);
                    _mint(msg.sender, i);
                }
            }
        """)
        scan = _scan_file(f, "src/Batch.sol")
        assert scan.evm_msg_value_in_loop
        risks = build_evm_risks([scan])
        assert any("msg.value" in r.pattern and "loop" in r.pattern for r in risks)

    def test_msg_value_outside_loop(self, tmp_path):
        """13.6: msg.value outside loop — no risk."""
        f = _write_sol(tmp_path, "Single.sol", """
            function mint() external payable {
                require(msg.value >= price);
                _mint(msg.sender, 1);
            }
        """)
        scan = _scan_file(f, "src/Single.sol")
        assert not scan.evm_msg_value_in_loop
        risks = build_evm_risks([scan])
        assert not any("msg.value" in r.pattern for r in risks)

    def test_no_evm_issues(self, tmp_path):
        """Clean contract produces no EVM-level risks."""
        f = _write_sol(tmp_path, "Token.sol", """
            function transfer(address to, uint256 amount) public {}
        """)
        scan = _scan_file(f, "src/Token.sol")
        risks = build_evm_risks([scan])
        assert len(risks) == 0


class TestLogicRisks:
    def test_state_machine_no_guard(self, tmp_path):
        """14.3: State enum + assignment without transition guard."""
        f = _write_sol(tmp_path, "Auction.sol", """
            enum Status { Open, Closed, Settled }
            Status public status;
            function close() external {
                status = Status.Closed;
            }
        """)
        scan = _scan_file(f, "src/Auction.sol")
        assert scan.logic_has_state_enum
        assert scan.logic_has_state_assign
        assert not scan.logic_has_state_guard
        risks = build_logic_risks([scan])
        assert any("without guards" in r.pattern for r in risks)

    def test_state_machine_with_guard(self, tmp_path):
        """14.3: State enum + assignment with proper guard."""
        f = _write_sol(tmp_path, "Auction.sol", """
            enum Status { Open, Closed, Settled }
            Status public status;
            function close() external {
                require(status == Status.Open);
                status = Status.Closed;
            }
        """)
        scan = _scan_file(f, "src/Auction.sol")
        assert scan.logic_has_state_enum
        assert scan.logic_has_state_assign
        assert scan.logic_has_state_guard
        risks = build_logic_risks([scan])
        # The "guards present" mitigation is no longer emitted as a risk. (#2843)
        assert not any("guards" in r.pattern for r in risks)

    def test_staking_no_slash(self, tmp_path):
        """14.4: Staking contract without slash function."""
        f = _write_sol(tmp_path, "Staking.sol", """
            function stake(uint256 amount) external {
                balances[msg.sender] += amount;
            }
        """)
        scan = _scan_file(f, "src/Staking.sol")
        assert scan.logic_has_staking
        assert not scan.logic_has_slash
        risks = build_logic_risks([scan])
        assert any("without slash" in r.pattern for r in risks)

    def test_staking_with_slash(self, tmp_path):
        """14.4: Staking contract with slash mechanism."""
        f = _write_sol(tmp_path, "Staking.sol", """
            function stake(uint256 amount) external {
                balances[msg.sender] += amount;
            }
            function slash(address validator, uint256 amount) external onlyOwner {}
        """)
        scan = _scan_file(f, "src/Staking.sol")
        assert scan.logic_has_staking
        assert scan.logic_has_slash
        risks = build_logic_risks([scan])
        # A present slash mechanism is a mitigation, not a risk entry. (#2843)
        assert not any("slash" in r.pattern for r in risks)

    def test_rate_model_no_clamp(self, tmp_path):
        """14.5: Rate model without boundary clamping."""
        f = _write_sol(tmp_path, "RateModel.sol", """
            function getBorrowRate(uint256 cash, uint256 borrows) external view returns (uint256) {
                uint256 utilization = borrows * 1e18 / (cash + borrows);
                return baseRate + utilization * multiplier;
            }
        """)
        scan = _scan_file(f, "src/RateModel.sol")
        assert scan.logic_has_rate_func
        assert not scan.logic_has_rate_clamp
        risks = build_logic_risks([scan])
        assert any("without boundary clamping" in r.pattern for r in risks)

    def test_rate_model_with_clamp(self, tmp_path):
        """14.5: Rate model with boundary clamping."""
        f = _write_sol(tmp_path, "RateModel.sol", """
            function getBorrowRate(uint256 cash, uint256 borrows) external view returns (uint256) {
                uint256 utilization = borrows * 1e18 / (cash + borrows);
                uint256 rate = baseRate + utilization * multiplier;
                return Math.min(rate, maxRate);
            }
        """)
        scan = _scan_file(f, "src/RateModel.sol")
        assert scan.logic_has_rate_func
        assert scan.logic_has_rate_clamp
        risks = build_logic_risks([scan])
        # Boundary clamping is a mitigation, not a risk entry. (#2843)
        assert not any("boundary clamping" in r.pattern for r in risks)

    def test_withdrawal_queue_no_fifo(self, tmp_path):
        """14.6: Withdrawal queue without FIFO enforcement."""
        f = _write_sol(tmp_path, "Vault.sol", """
            function requestWithdraw(uint256 amount) external {
                withdrawalQueue.push(Request(msg.sender, amount));
            }
        """)
        scan = _scan_file(f, "src/Vault.sol")
        assert scan.logic_has_withdrawal_queue
        assert not scan.logic_has_queue_fifo
        risks = build_logic_risks([scan])
        assert any("without FIFO" in r.pattern for r in risks)

    def test_withdrawal_queue_with_fifo(self, tmp_path):
        """14.6: Withdrawal queue with FIFO enforcement."""
        f = _write_sol(tmp_path, "Vault.sol", """
            function requestWithdraw(uint256 amount) external {
                withdrawalQueue.push(Request(msg.sender, amount));
            }
            function processQueue() external {
                Request memory r = firstInQueue();
                partialFill(r);
            }
        """)
        scan = _scan_file(f, "src/Vault.sol")
        assert scan.logic_has_withdrawal_queue
        assert scan.logic_has_queue_fifo
        risks = build_logic_risks([scan])
        assert not any("without FIFO" in r.pattern for r in risks)

    def test_withdrawal_queue_unbounded(self, tmp_path):
        """14.6: Withdrawal queue without bounded length."""
        f = _write_sol(tmp_path, "Vault.sol", """
            function requestWithdraw(uint256 amount) external {
                withdrawalQueue.push(Request(msg.sender, amount));
            }
        """)
        scan = _scan_file(f, "src/Vault.sol")
        assert scan.logic_has_withdrawal_queue
        assert not scan.logic_has_queue_bounded
        risks = build_logic_risks([scan])
        assert any("without bounded length" in r.pattern for r in risks)

    def test_no_logic_issues(self, tmp_path):
        """Clean contract produces no logic risks."""
        f = _write_sol(tmp_path, "Token.sol", """
            function transfer(address to, uint256 amount) public {}
        """)
        scan = _scan_file(f, "src/Token.sol")
        risks = build_logic_risks([scan])
        assert len(risks) == 0


class TestInfoDisclosureRisks:
    def test_commit_reveal_no_salt(self, tmp_path):
        """15.2: Commit-reveal without salt — predictable."""
        f = _write_sol(tmp_path, "Auction.sol", """
            mapping(address => bytes32) public commitments;
            function commitBid(bytes32 hash) external {
                commitments[msg.sender] = hash;
            }
            function revealBid(uint256 amount) external {
                require(keccak256(abi.encode(amount)) == commitments[msg.sender]);
            }
        """)
        scan = _scan_file(f, "src/Auction.sol")
        assert scan.info_has_commit
        assert scan.info_has_reveal
        assert not scan.info_has_commit_salt
        risks = build_info_disclosure_risks([scan])
        assert any("without salt" in r.pattern for r in risks)

    def test_commit_reveal_with_salt(self, tmp_path):
        """15.2: Commit-reveal with salt — secure."""
        f = _write_sol(tmp_path, "Auction.sol", """
            mapping(address => bytes32) public commitments;
            function commitBid(bytes32 hash) external {
                commitments[msg.sender] = hash;
            }
            function revealBid(uint256 amount, bytes32 salt) external {
                require(keccak256(abi.encode(amount, salt)) == commitments[msg.sender]);
            }
        """)
        scan = _scan_file(f, "src/Auction.sol")
        assert scan.info_has_commit
        assert scan.info_has_reveal
        assert scan.info_has_commit_salt
        risks = build_info_disclosure_risks([scan])
        # A salted commitment is a mitigation, not a risk entry. (#2843)
        assert not any("salt" in r.pattern for r in risks)

    def test_sensitive_param_no_private(self, tmp_path):
        """15.3: Bid function with visible calldata — front-runnable."""
        f = _write_sol(tmp_path, "Auction.sol", """
            function placeBid(uint256 amount) external payable {
                bids[msg.sender] = amount;
            }
        """)
        scan = _scan_file(f, "src/Auction.sol")
        assert scan.info_has_sensitive_param
        assert not scan.info_has_private_submit
        risks = build_info_disclosure_risks([scan])
        assert any("front-runnable" in r.pattern for r in risks)

    def test_sensitive_param_with_private(self, tmp_path):
        """15.3: Bid with sealed/encrypted submission."""
        f = _write_sol(tmp_path, "Auction.sol", """
            function placeBid(uint256 amount) external payable {
                sealedBid[msg.sender] = amount;
            }
        """)
        scan = _scan_file(f, "src/Auction.sol")
        assert scan.info_has_sensitive_param
        assert scan.info_has_private_submit
        risks = build_info_disclosure_risks([scan])
        # Private/encrypted submission is a mitigation, not a risk entry. (#2843)
        assert not any("private" in r.pattern for r in risks)
        assert not any("front-runnable" in r.pattern for r in risks)

    def test_no_info_disclosure(self, tmp_path):
        """Clean contract produces no info disclosure risks."""
        f = _write_sol(tmp_path, "Token.sol", """
            function transfer(address to, uint256 amount) public {}
        """)
        scan = _scan_file(f, "src/Token.sol")
        risks = build_info_disclosure_risks([scan])
        assert len(risks) == 0


class TestUpgradeProxyRisks:
    def test_transparent_no_admin(self, tmp_path):
        """7.4: Transparent proxy without ProxyAdmin — selector clash risk."""
        f = _write_sol(tmp_path, "Proxy.sol", """
            import "@openzeppelin/contracts/proxy/transparent/TransparentUpgradeableProxy.sol";
            contract MyProxy is TransparentUpgradeableProxy {
                constructor(address impl, address adm, bytes memory data)
                    TransparentUpgradeableProxy(impl, adm, data) {}
            }
        """)
        scan = _scan_file(f, "src/Proxy.sol")
        assert scan.proxy_has_transparent
        assert not scan.proxy_has_admin_isolated
        risks = build_upgrade_proxy_risks([scan])
        assert any("selector clash" in r.pattern for r in risks)

    def test_transparent_with_admin(self, tmp_path):
        """7.4: Transparent proxy with ProxyAdmin — mitigated."""
        f = _write_sol(tmp_path, "Proxy.sol", """
            import "@openzeppelin/contracts/proxy/transparent/TransparentUpgradeableProxy.sol";
            import "@openzeppelin/contracts/proxy/transparent/ProxyAdmin.sol";
            contract MyProxy is TransparentUpgradeableProxy {
                ProxyAdmin public admin;
            }
        """)
        scan = _scan_file(f, "src/Proxy.sol")
        assert scan.proxy_has_transparent
        assert scan.proxy_has_admin_isolated
        risks = build_upgrade_proxy_risks([scan])
        # ProxyAdmin isolation is a mitigation, not a risk entry. (#2843)
        assert not any("ProxyAdmin" in r.pattern for r in risks)
        assert not any("selector clash" in r.pattern for r in risks)

    def test_beacon_no_staged(self, tmp_path):
        """7.5: Beacon proxy without staged rollout — shared vuln."""
        f = _write_sol(tmp_path, "Factory.sol", """
            import "@openzeppelin/contracts/proxy/beacon/BeaconProxy.sol";
            import "@openzeppelin/contracts/proxy/beacon/UpgradeableBeacon.sol";
            contract Factory {
                UpgradeableBeacon public beacon;
                function deploy() external returns (address) {
                    return address(new BeaconProxy(address(beacon), ""));
                }
            }
        """)
        scan = _scan_file(f, "src/Factory.sol")
        assert scan.proxy_has_beacon
        assert not scan.proxy_has_beacon_staged
        risks = build_upgrade_proxy_risks([scan])
        assert any("shared upgrade risk" in r.pattern for r in risks)

    def test_beacon_with_staged(self, tmp_path):
        """7.5: Beacon proxy with canary — mitigated."""
        f = _write_sol(tmp_path, "Factory.sol", """
            import "@openzeppelin/contracts/proxy/beacon/BeaconProxy.sol";
            UpgradeableBeacon public beacon;
            UpgradeableBeacon public canary;
            function stagedUpgrade(address newImpl) external {
                canary.upgradeTo(newImpl);
            }
        """)
        scan = _scan_file(f, "src/Factory.sol")
        assert scan.proxy_has_beacon
        assert scan.proxy_has_beacon_staged
        risks = build_upgrade_proxy_risks([scan])
        # A staged/canary rollout is a mitigation, not a risk entry. (#2843)
        assert not any("staged" in r.pattern for r in risks)
        assert not any("shared upgrade risk" in r.pattern for r in risks)

    def test_immutable_in_upgradeable(self, tmp_path):
        """7.7: Immutable variable in upgradeable contract — lost on upgrade."""
        f = _write_sol(tmp_path, "Vault.sol", """
            import "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
            contract Vault is Initializable {
                address public immutable WETH;
                constructor(address _weth) { WETH = _weth; }
                function initialize() external initializer {}
            }
        """)
        scan = _scan_file(f, "src/Vault.sol")
        assert scan.proxy_has_immutable_var
        assert scan.proxy_has_upgradeable
        risks = build_upgrade_proxy_risks([scan])
        assert any("lost on upgrade" in r.pattern for r in risks)

    def test_immutable_no_proxy(self, tmp_path):
        """7.7: Immutable in non-upgradeable contract — no risk."""
        f = _write_sol(tmp_path, "Token.sol", """
            contract Token {
                address public immutable OWNER;
                constructor() { OWNER = msg.sender; }
            }
        """)
        scan = _scan_file(f, "src/Token.sol")
        assert scan.proxy_has_immutable_var
        assert not scan.proxy_has_upgradeable
        risks = build_upgrade_proxy_risks([scan])
        assert len(risks) == 0

    def test_upgradeable_no_immutable(self, tmp_path):
        """7.7: Upgradeable without immutable — no risk."""
        f = _write_sol(tmp_path, "Vault.sol", """
            import "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
            contract Vault is UUPSUpgradeable {
                function _authorizeUpgrade(address) internal override onlyOwner {}
            }
        """)
        scan = _scan_file(f, "src/Vault.sol")
        assert not scan.proxy_has_immutable_var
        assert scan.proxy_has_upgradeable
        risks = build_upgrade_proxy_risks([scan])
        assert not any("lost on upgrade" in r.pattern for r in risks)

    def test_clean_contract(self, tmp_path):
        """No proxy patterns — no risks."""
        f = _write_sol(tmp_path, "Token.sol", """
            contract Token {
                function transfer(address to, uint256 amount) public {}
            }
        """)
        scan = _scan_file(f, "src/Token.sol")
        risks = build_upgrade_proxy_risks([scan])
        assert len(risks) == 0


from pathlib import Path

from audit_core.models import (
    AsyncBoundary,
    AttackSurface,
    AttackSurfaceEntry,
    Dependency,
    EncodingRisk,
    ErrorHandlingIssue,
    LifecycleState,
    LivenessDependency,
    TimingDependency,
)
from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
    _FileScan,
    _scan_file,
    build_async_boundaries,
    build_attack_surface_summary,
    build_bridge_risks,
    build_encoding_risks,
    build_error_handling,
    build_evm_risks,
    build_flash_loan_risks,
    build_governance_risks,
    build_info_disclosure_risks,
    build_lifecycle,
    build_liveness_deps,
    build_logic_risks,
    build_timing_deps,
    build_upgrade_proxy_risks,
    count_answered,
    derive_invariants,
    detect_gaps,
    run_fingerprinting_questions,
    scan_rs_text,
    scan_text,
    stored_enum_types,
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


# ── Q15: Liveness / off-chain-actor dependencies ─────────────────────────

class TestLivenessDeps:
    def test_keeper(self, tmp_path):
        f = _write_sol(tmp_path, "Vault.sol", """
            function performUpkeep(bytes calldata data) external {}
            function checkUpkeep(bytes calldata) external returns (bool, bytes memory) {}
        """)
        scan = _scan_file(f, "src/Vault.sol")
        assert scan.liveness_keeper
        deps = build_liveness_deps([scan])
        assert any(d.actor == "automation-keeper" for d in deps)

    def test_liquidator(self, tmp_path):
        f = _write_sol(tmp_path, "Lending.sol", """
            function liquidate(address user) external {}
        """)
        scan = _scan_file(f, "src/Lending.sol")
        assert scan.liveness_liquidator
        deps = build_liveness_deps([scan])
        assert any(d.actor == "liquidator" for d in deps)

    def test_sequencer(self, tmp_path):
        f = _write_sol(tmp_path, "Oracle.sol", """
            AggregatorV2V3Interface public sequencerUptimeFeed;
        """)
        scan = _scan_file(f, "src/Oracle.sol")
        assert scan.liveness_sequencer
        deps = build_liveness_deps([scan])
        assert any(d.actor == "l2-sequencer" for d in deps)

    def test_cranker(self, tmp_path):
        f = _write_sol(tmp_path, "Perp.sol", """
            function processEpoch() external {}
        """)
        scan = _scan_file(f, "src/Perp.sol")
        assert scan.liveness_cranker
        deps = build_liveness_deps([scan])
        assert any(d.actor == "epoch-cranker" for d in deps)
        assert all(d.impact for d in deps)

    def test_no_liveness(self, tmp_path):
        f = _write_sol(tmp_path, "Plain.sol", "contract Plain { uint256 x; }")
        scan = _scan_file(f, "src/Plain.sol")
        assert build_liveness_deps([scan]) == []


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
        # Members are recorded qualified by their enum type so a non-lifecycle
        # enum is legible as such downstream. (#2827)
        f = _write_sol(tmp_path, "Pool.sol", """
            enum Status { Active, Paused, Deprecated }
        """)
        scan = _scan_file(f, "src/Pool.sol")
        assert "Status.Active" in scan.state_enums
        assert "Status.Paused" in scan.state_enums
        assert "Status.Deprecated" in scan.state_enums

    def test_state_enum_non_status_name(self, tmp_path):
        # #947: lifecycle enums named Phase/Round/Epoch/Mode (no "stat") must
        # be captured so the 14.3 state-guard check can run.
        f = _write_sol(tmp_path, "Auction.sol", """
            enum Phase { Open, Accepting, Settled }
        """)
        scan = _scan_file(f, "src/Auction.sol")
        assert "Phase.Open" in scan.state_enums
        assert "Phase.Accepting" in scan.state_enums
        assert "Phase.Settled" in scan.state_enums
        assert scan.logic_has_state_enum
        assert scan.state_enum_types == ["Phase"]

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
            try target.foo() {} catch {}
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
            try x.foo() {} catch (bytes memory) {}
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

    def test_error_handling_soroban_labels(self):
        # #958: Soroban/Rust artifacts get framework-aware labels, not
        # Solidity-worded ".call"/".transfer" strings.
        scans = [_FileScan(path="src/lib.rs", low_level_calls=1, unchecked_returns=1)]
        patterns = {i.pattern for i in build_error_handling(scans, is_soroban=True)}
        assert any("invoke_contract" in p for p in patterns)
        assert any("unwrap" in p for p in patterns)
        assert not any(".delegatecall" in p for p in patterns)
        assert not any(".transfer/.send" in p for p in patterns)

    def test_error_handling_solidity_labels_default(self):
        scans = [_FileScan(path="src/A.sol", low_level_calls=1, unchecked_returns=1)]
        patterns = {i.pattern for i in build_error_handling(scans)}
        assert any("low-level calls" in p for p in patterns)
        assert any(".transfer/.send" in p for p in patterns)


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

    def test_encode_packed_dynamic_collision(self, tmp_path):
        # Types are resolved from declarations, not argument-name prefixes. (#946)
        f = _write_sol(tmp_path, "Hash.sol", """
            string s1; string s2;
            bytes[] arr1; bytes[] arr2;
            bytes32 h = keccak256(abi.encodePacked(a, b));
            bytes32 h2 = keccak256(abi.encodePacked(s1, s2)); // string, string
            bytes32 h3 = keccak256(abi.encodePacked(arr1, arr2)); // bytes[], bytes[]
        """)
        scan = _scan_file(f, "src/Hash.sol")
        assert scan.encode_packed >= 3
        assert scan.encode_packed_dynamic_collision

        scans = [scan]
        risks = build_encoding_risks(scans)
        patterns = {r.pattern for r in risks}
        assert any("SWC-133" in p for p in patterns)

    def test_encode_packed_static_addresses_no_collision(self, tmp_path):
        # #946: two address args named sender/spender must NOT trip SWC-133
        # just because their names start with "s".
        f = _write_sol(tmp_path, "NoCol.sol", """
            address sender; address spender;
            bytes32 h = keccak256(abi.encodePacked(sender, spender));
        """)
        scan = _scan_file(f, "src/NoCol.sol")
        assert scan.encode_packed >= 1
        assert not scan.encode_packed_dynamic_collision

    def test_encode_packed_string_literal_and_bytes_collision(self, tmp_path):
        # A string literal plus a declared bytes value is a real collision.
        f = _write_sol(tmp_path, "Lit.sol", """
            bytes data;
            bytes32 h = keccak256(abi.encodePacked("domain", data));
        """)
        scan = _scan_file(f, "src/Lit.sol")
        assert scan.encode_packed_dynamic_collision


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
            livenessDeps=[LivenessDependency(actor="liquidator", files=["V.sol"])],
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
            try x.foo() {} catch (bytes memory) {}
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
            PoolState public poolState;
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
            try oracle.getPrice() {} catch {}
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

    def test_soroban_value_flows(self, tmp_path):
        """#1268: Soroban run emits attack_surface.valueFlows (cross-contract
        invokes + token ops) so the Phase 2 cross-contract-invoke boundary fires."""
        src = tmp_path / "contracts" / "vault" / "src"
        src.mkdir(parents=True)
        (src / "lib.rs").write_text(
            "use soroban_sdk::{contract, contractimpl, token, Address, Env};\n"
            "#[contractimpl]\n"
            "impl Vault {\n"
            "    pub fn pay(env: Env, from: Address, to: Address, amount: i128) {\n"
            "        let client = token::Client::new(&env, &to);\n"
            "        client.transfer(&from, &to, &amount);\n"
            "    }\n"
            "}\n"
        )
        result = run_fingerprinting_questions(
            tmp_path, scope={}, fingerprint={"framework": "soroban"},
            actors={}, value_flow={},
        )
        mechs = {vf["mechanism"] for vf in result.valueFlows}
        assert "cross-contract-invoke" in mechs
        assert "token-transfer" in mechs

    def test_evm_no_value_flows(self, tmp_path):
        """EVM targets leave attack_surface.valueFlows empty (Soroban-only)."""
        _write_sol(tmp_path, "V.sol", "contract V { function f() external {} }")
        result = run_fingerprinting_questions(
            tmp_path, scope={}, fingerprint={}, actors={}, value_flow={},
        )
        assert result.valueFlows == []


# ── Regex refinement tests ────────────────────────────────────────────────


class TestGovTimelockRegexRefinement:
    """Verify GOV_TIMELOCK_REF doesn't match bare comments, but catches
    real structural references like variable decls and function args."""

    def test_timelock_variable_decl(self, tmp_path):
        f = _write_sol(tmp_path, "Gov.sol", """
            function execute(uint256 id) public {}
            address public _timelock = address(0);
        """)
        scan = _scan_file(f, "src/Gov.sol")
        assert scan.gov_has_timelock

    def test_timelock_controller_import(self, tmp_path):
        f = _write_sol(tmp_path, "Gov.sol", """
            function executeProposal(uint256 id) public {}
            TimelockController _tc;
        """)
        scan = _scan_file(f, "src/Gov.sol")
        assert scan.gov_has_timelock

    def test_timelock_delay_check(self, tmp_path):
        f = _write_sol(tmp_path, "Gov.sol", """
            function execute(uint256 id) public {}
            require(delay >= MIN_DELAY, "too short");
        """)
        scan = _scan_file(f, "src/Gov.sol")
        assert scan.gov_has_timelock

    def test_eta_comparison(self, tmp_path):
        f = _write_sol(tmp_path, "Gov.sol", """
            function execute(uint256 id) public {}
            require(eta <= block.timestamp);
        """)
        scan = _scan_file(f, "src/Gov.sol")
        assert scan.gov_has_timelock

    def test_timelock_function_call(self, tmp_path):
        f = _write_sol(tmp_path, "Gov.sol", """
            function execute(uint256 id) public {}
            timelock.schedule(target, value, data, predecessor, salt, delay);
        """)
        scan = _scan_file(f, "src/Gov.sol")
        assert scan.gov_has_timelock

    def test_no_timelock_just_execute(self, tmp_path):
        """Execute function without any timelock reference → should flag."""
        f = _write_sol(tmp_path, "Gov.sol", """
            function executeProposal(address target) public {
                target.call(abi.encodeWithSignature("run()"));
            }
        """)
        scan = _scan_file(f, "src/Gov.sol")
        assert scan.gov_has_execute
        assert not scan.gov_has_timelock


class TestRateClampRegexRefinement:
    """Verify LOGIC_RATE_CLAMP matches rate-specific clamping, not unrelated
    comparisons that happen to be near 'rate' textually."""

    def test_math_min_rate(self, tmp_path):
        """Math.min wrapping a rate variable → positive."""
        f = _write_sol(tmp_path, "Rate.sol", """
            function getBorrowRate(uint256 cash, uint256 borrows) external view returns (uint256) {
                return Math.min(rate, maxRate);
            }
        """)
        scan = _scan_file(f, "src/Rate.sol")
        assert scan.logic_has_rate_func
        assert scan.logic_has_rate_clamp

    def test_rate_gte_comparison(self, tmp_path):
        """rate >= 0 → clamping boundary check."""
        f = _write_sol(tmp_path, "Rate.sol", """
            function getBorrowRate(uint256 u) external view returns (uint256) {
                uint256 rate = baseRate + u * slope;
                require(rate >= 0);
                return rate;
            }
        """)
        scan = _scan_file(f, "src/Rate.sol")
        assert scan.logic_has_rate_func
        assert scan.logic_has_rate_clamp

    def test_rate_lte_max(self, tmp_path):
        """rate <= MAX_RATE → boundary clamp."""
        f = _write_sol(tmp_path, "Rate.sol", """
            function getBorrowRate(uint256 u) external view returns (uint256) {
                uint256 rate = baseRate + u * slope;
                require(rate <= MAX_RATE);
                return rate;
            }
        """)
        scan = _scan_file(f, "src/Rate.sol")
        assert scan.logic_has_rate_func
        assert scan.logic_has_rate_clamp

    def test_utilization_capped(self, tmp_path):
        """utilization inside Math.max → positive."""
        f = _write_sol(tmp_path, "Rate.sol", """
            function getSupplyRate(uint256 u) external view returns (uint256) {
                return max(utilization, MIN_UTIL);
            }
        """)
        scan = _scan_file(f, "src/Rate.sol")
        assert scan.logic_has_rate_func
        assert scan.logic_has_rate_clamp

    def test_no_clamp_just_rate_calc(self, tmp_path):
        """Pure rate computation without any min/max/comparison → no clamp."""
        f = _write_sol(tmp_path, "Rate.sol", """
            function getBorrowRate(uint256 cash, uint256 borrows) external view returns (uint256) {
                uint256 utilization = borrows * 1e18 / (cash + borrows);
                return baseRate + utilization * multiplier;
            }
        """)
        scan = _scan_file(f, "src/Rate.sol")
        assert scan.logic_has_rate_func
        assert not scan.logic_has_rate_clamp


class TestMsgValueLoopRegexRefinement:
    """Verify EVM_MSG_VALUE_IN_LOOP handles nested braces and doesn't
    match msg.value *outside* the loop body."""

    def test_msg_value_after_nested_if(self, tmp_path):
        """msg.value after a nested if block but still inside the loop."""
        f = _write_sol(tmp_path, "Batch.sol", """
            function batchBuy(uint256 count) external payable {
                for (uint256 i = 0; i < count; i++) {
                    if (i > 0) {
                        doSomething();
                    }
                    require(msg.value >= price * count);
                }
            }
        """)
        scan = _scan_file(f, "src/Batch.sol")
        assert scan.evm_msg_value_in_loop

    def test_msg_value_in_nested_block(self, tmp_path):
        """msg.value inside a nested if inside the loop."""
        f = _write_sol(tmp_path, "Batch.sol", """
            function batchMint(uint256 count) external payable {
                for (uint256 i = 0; i < count; i++) {
                    if (items[i].price > 0) {
                        require(msg.value >= items[i].price);
                    }
                    _mint(msg.sender, i);
                }
            }
        """)
        scan = _scan_file(f, "src/Batch.sol")
        assert scan.evm_msg_value_in_loop

    def test_while_loop_msg_value(self, tmp_path):
        """while loop containing msg.value."""
        f = _write_sol(tmp_path, "Batch.sol", """
            function processQueue() external payable {
                uint256 i = 0;
                while (i < queue.length) {
                    if (queue[i].active) {
                        _process(queue[i], msg.value);
                    }
                    i++;
                }
            }
        """)
        scan = _scan_file(f, "src/Batch.sol")
        assert scan.evm_msg_value_in_loop

    def test_msg_value_only_before_loop(self, tmp_path):
        """msg.value checked before loop — no risk."""
        f = _write_sol(tmp_path, "Batch.sol", """
            function batchMint(uint256 count) external payable {
                require(msg.value >= price * count);
                for (uint256 i = 0; i < count; i++) {
                    _mint(msg.sender, i);
                }
            }
        """)
        scan = _scan_file(f, "src/Batch.sol")
        assert not scan.evm_msg_value_in_loop


# ── Edge-case hardening ──────────────────────────────────────────────────


class TestEdgeCaseHardening:
    """Verify build_*_risks & synthesis functions handle empty lists,
    None values, and malformed input without crashing."""

    def test_build_governance_risks_empty(self):
        assert build_governance_risks([]) == []

    def test_build_bridge_risks_empty(self):
        assert build_bridge_risks([]) == []

    def test_build_flash_loan_risks_empty(self):
        assert build_flash_loan_risks([]) == []

    def test_build_evm_risks_empty(self):
        assert build_evm_risks([]) == []

    def test_build_logic_risks_empty(self):
        assert build_logic_risks([]) == []

    def test_build_info_disclosure_risks_empty(self):
        assert build_info_disclosure_risks([]) == []

    def test_build_upgrade_proxy_risks_empty(self):
        assert build_upgrade_proxy_risks([]) == []

    def test_build_encoding_risks_empty(self):
        assert build_encoding_risks([]) == []

    def test_build_async_boundaries_empty(self):
        assert build_async_boundaries([]) == []

    def test_build_lifecycle_empty(self):
        assert build_lifecycle([]) == []

    def test_build_timing_deps_empty(self):
        assert build_timing_deps([]) == []

    def test_build_error_handling_empty(self):
        assert build_error_handling([]) == []

    def test_derive_invariants_empty(self):
        assert derive_invariants([], {}, {}) == []

    def test_detect_gaps_empty(self):
        gaps = detect_gaps({}, {}, {})
        # Everything empty → all gaps should fire
        assert len(gaps) > 0
        assert any("Q1" in g for g in gaps)

    def test_count_answered_empty(self):
        result = count_answered(
            {}, {}, {},
            AttackSurface(),
        )
        assert result == 0

    def test_build_attack_surface_summary_empty(self):
        entries = build_attack_surface_summary([], {}, {}, {})
        assert entries == []

    def test_detect_gaps_all_present(self):
        """Fully populated inputs → no gaps."""
        fingerprint = {
            "category": "lending",
            "compositionModel": "aave",
            "upgradeModel": "UUPS",
            "unusualPatterns": ["something"],
        }
        actors = {
            "trustBoundaries": ["admin-user"],
            "authModel": "RBAC",
        }
        value_flow = {
            "valueCustody": {"direct": ["src/Vault.sol"]},
            "accountingModel": "ERC-4626",
            "tokenSurface": {"erc20s": ["USDC"]},
            "mevExposure": {"sandwichTargets": ["swap"]},
            "roundingStrategy": {"direction": "down"},
            "economicParams": {"feeRates": ["0.3%"]},
        }
        gaps = detect_gaps(fingerprint, actors, value_flow)
        assert gaps == []

    def test_count_answered_full(self):
        """All 20 questions answered → count = 20."""
        fingerprint = {
            "category": "lending",
            "compositionModel": "aave",
            "upgradeModel": "UUPS",
            "unusualPatterns": ["something"],
            "dependencies": [{"name": "openzeppelin"}],
        }
        actors = {
            "trustBoundaries": ["admin-user"],
            "authModel": "RBAC",
        }
        value_flow = {
            "valueCustody": {"direct": ["Vault.sol"]},
            "accountingModel": "ERC-4626",
            "tokenSurface": {"erc20s": ["USDC"]},
            "mevExposure": {"sandwichTargets": ["swap"]},
            "roundingStrategy": {"direction": "down"},
            "economicParams": {"feeRates": ["0.3%"]},
        }
        surface = AttackSurface(
            dependencies=[Dependency(name="oz", type="lib")],
            asyncBoundaries=[AsyncBoundary(pattern="queue", files=["f"])],
            lifecycle=[LifecycleState(state="init", entryFunctions=["i"])],
            timingDeps=[TimingDependency(pattern="ts", files=["f"])],
            invariants=["inv1"],
            errorHandling=[ErrorHandlingIssue(pattern="catch", files=["f"])],
            encodingRisks=[EncodingRisk(pattern="enc", files=["f"])],
            livenessDeps=[
                LivenessDependency(actor="liquidator", files=["f"], impact="bad debt")
            ],
            attackSurface=[AttackSurfaceEntry(target="t", priority="high", rationale="r")],
        )
        result = count_answered(fingerprint, actors, value_flow, surface)
        assert result == 20

    def test_run_fingerprinting_questions_empty_repo(self, tmp_path):
        """Empty repo → returns valid AttackSurface with zero-length lists."""
        src = tmp_path / "src"
        src.mkdir()
        result = run_fingerprinting_questions(
            tmp_path, {}, {}, {}, {},
        )
        assert isinstance(result, AttackSurface)
        assert result.questionsAnswered == 0
        assert len(result.gaps) > 0


# ── #1766: regex-precedence, correlation & robustness fixes ───────────────


class TestGovRegexPrecedence1766:
    """The two ungrouped-alternation regex bugs that fired on ~every EVM
    contract (GOV_SNAPSHOT_AT_CREATION, GOV_QUORUM_TOTALSUPPLY). (#1766)"""

    def test_snapshot_timestamp_creation_still_matches(self, tmp_path):
        f = _write_sol(tmp_path, "Gov.sol", """
            uint256 public snapshot = block.timestamp;
        """)
        scan = _scan_file(f, "src/Gov.sol")
        assert scan.gov_snapshot_at_creation

    def test_snapshot_block_number_creation_still_matches(self, tmp_path):
        f = _write_sol(tmp_path, "Gov.sol", """
            uint256 public snapshot = block.number;
        """)
        scan = _scan_file(f, "src/Gov.sol")
        assert scan.gov_snapshot_at_creation

    def test_plain_erc20_block_timestamp_not_snapshot(self, tmp_path):
        # A permit deadline reading block.timestamp must NOT set
        # gov_snapshot_at_creation — the unparenthesised `|` used to match a
        # bare `block.timestamp` anywhere.
        f = _write_sol(tmp_path, "ERC20.sol", """
            function permit(address owner, address spender, uint256 value, uint256 deadline) external {
                require(block.timestamp <= deadline, "expired");
            }
            function totalSupply() public view returns (uint256) { return _total; }
        """)
        scan = _scan_file(f, "src/ERC20.sol")
        assert not scan.gov_snapshot_at_creation
        assert not scan.gov_quorum_totalsupply
        risks = build_governance_risks([scan])
        assert not any("snapshot at creation" in r.pattern for r in risks)
        assert not any("Quorum based on totalSupply" in r.pattern for r in risks)

    def test_quorum_totalsupply_expression_still_matches(self, tmp_path):
        f = _write_sol(tmp_path, "Gov.sol", """
            uint256 public quorum = totalSupply() * 4 / 100;
        """)
        scan = _scan_file(f, "src/Gov.sol")
        assert scan.gov_quorum_totalsupply

    def test_plain_totalsupply_call_not_quorum(self, tmp_path):
        # A bare totalSupply() call with no quorum context must NOT set
        # gov_quorum_totalsupply — the second branch used to match any call.
        f = _write_sol(tmp_path, "ERC20.sol", """
            function balanceRatio(address who) external view returns (uint256) {
                return balanceOf(who) * 1e18 / totalSupply();
            }
        """)
        scan = _scan_file(f, "src/ERC20.sol")
        assert not scan.gov_quorum_totalsupply

    def test_quorumvotes_identifier_not_quorum(self, tmp_path):
        # `quorumVotes` (identifier starting with "quorum") near a totalSupply()
        # call must not trip the quorum-context match.
        f = _write_sol(tmp_path, "Gov.sol", """
            function quorumVotes() public view returns (uint256) {
                return totalSupply();
            }
        """)
        scan = _scan_file(f, "src/Gov.sol")
        assert not scan.gov_quorum_totalsupply


class TestTotalSupplyInvariant1766:
    """TOTAL_SUPPLY_INVARIANT must require a comparison, not a plain
    assignment, and build_flash_loan_risks must correlate per-file. (#1766)"""

    def test_plain_assignment_not_invariant(self, tmp_path):
        f = _write_sol(tmp_path, "Token.sol", """
            function _mint(address to, uint256 amount) internal {
                totalSupply = totalSupply + amount;
            }
        """)
        scan = _scan_file(f, "src/Token.sol")
        assert not scan.flash_has_supply_invariant

    def test_comparison_is_invariant(self, tmp_path):
        f = _write_sol(tmp_path, "Cap.sol", """
            function _mint(address to, uint256 amount) internal {
                if (totalSupply >= maxSupply) revert("cap");
            }
        """)
        scan = _scan_file(f, "src/Cap.sol")
        assert scan.flash_has_supply_invariant

    def test_flash_mint_plus_normal_erc20_no_inflation(self, tmp_path):
        # Flash mint in one file + a normal ERC20 doing plain totalSupply
        # assignment in another → the regex fix means the ERC20 isn't a supply
        # invariant, so no inflation risk (only "capability present").
        f1 = _write_sol(tmp_path, "FlashLender.sol", """
            function flashMint(address token, uint256 amount) external {}
        """)
        f2 = _write_sol(tmp_path, "Token.sol", """
            function _mint(address to, uint256 amount) internal {
                totalSupply = totalSupply + amount;
            }
        """)
        s1 = _scan_file(f1, "src/FlashLender.sol")
        s2 = _scan_file(f2, "src/Token.sol")
        assert s1.flash_has_mint
        assert not s2.flash_has_supply_invariant
        risks = build_flash_loan_risks([s1, s2])
        assert not any("inflation" in r.pattern for r in risks)
        assert any("capability present" in r.pattern for r in risks)

    def test_flash_mint_and_invariant_separate_files_no_inflation(self, tmp_path):
        # Even with a genuine totalSupply comparison, if it's in a *different*
        # file from the flash mint the per-file correlation must not fire the
        # inflation risk (nor drag the unrelated file into the finding).
        f1 = _write_sol(tmp_path, "FlashLender.sol", """
            function flashMint(address token, uint256 amount) external {}
        """)
        f2 = _write_sol(tmp_path, "Governor.sol", """
            require(totalSupply() >= quorumThreshold);
        """)
        s1 = _scan_file(f1, "src/FlashLender.sol")
        s2 = _scan_file(f2, "src/Governor.sol")
        assert s1.flash_has_mint
        assert s2.flash_has_supply_invariant
        risks = build_flash_loan_risks([s1, s2])
        assert not any("inflation" in r.pattern for r in risks)
        assert any("capability present" in r.pattern for r in risks)


class TestGapCountDivergence1766:
    """detect_gaps and count_answered must check identical key sets for Q2 and
    Q12 so a target isn't simultaneously 'answered' and flagged a gap. (#1766)"""

    def test_q2_accounting_only_not_gap_and_counted(self):
        vf = {"valueCustody": {"accountingOnly": ["src/V.sol"]}}
        assert not any(g.startswith("Q2") for g in detect_gaps({}, {}, vf))
        # Q2 is the only answered question here.
        assert count_answered({}, {}, vf, AttackSurface()) == 1

    def test_q12_backrun_only_not_gap_and_counted(self):
        vf = {"mevExposure": {"backrunTargets": ["swap"]}}
        assert not any(g.startswith("Q12") for g in detect_gaps({}, {}, vf))
        # Q12 is the only answered question here.
        assert count_answered({}, {}, vf, AttackSurface()) == 1


class TestSorobanNoReceiveGuard1766:
    """build_error_handling must not emit the EVM-only 'no receive()' issue for
    Soroban/Rust targets. (#1766)"""

    def test_soroban_skips_no_receive(self):
        # handles_eth is set so the Soroban guard is what suppresses the issue,
        # not the #3150 ETH-handling gate.
        scan = _FileScan(path="src/lib.rs", external_calls=1, handles_eth=True)
        patterns = {i.pattern for i in build_error_handling([scan], is_soroban=True)}
        assert not any("no receive()" in p for p in patterns)

    def test_evm_still_emits_no_receive(self):
        # Was `_FileScan(path="src/A.sol", external_calls=1)` — an EVM file with
        # no ETH evidence at all, which the #3150 gate now (correctly) drops.
        # The issue is for contracts meant to receive ETH, so the fixture states
        # that. (#3150)
        scan = _FileScan(path="src/A.sol", external_calls=1, handles_eth=True)
        patterns = {i.pattern for i in build_error_handling([scan])}
        assert any("no receive()" in p for p in patterns)


class TestLifecycleEntryFunctions1766:
    """LifecycleState.entryFunctions must hold function names only — never file
    paths — for enum-derived and Emergency/Migration states. (#1766)"""

    def test_enum_state_has_no_path_entry_functions(self, tmp_path):
        # Stored, per the #3470 gate; the test is about entryFunctions.
        f = _write_sol(tmp_path, "Pool.sol", """
            enum Status { Open, Closed, Settled }
            contract Pool { Status public status; }
        """)
        scans = [_scan_file(f, "src/Pool.sol")]
        states = build_lifecycle(scans)
        # Enum-derived states are type-qualified now. (#2827)
        enum_states = [
            s for s in states
            if s.state in ("Status.Open", "Status.Closed", "Status.Settled")
        ]
        assert enum_states
        for s in states:
            assert not any(".sol" in fn for fn in s.entryFunctions)
        for s in enum_states:
            assert s.entryFunctions == []

    def test_migration_entry_functions_are_functions(self, tmp_path):
        f = _write_sol(tmp_path, "Vault.sol", """
            function emergencyWithdraw() external onlyOwner {}
            function migrate(address newVault) external onlyOwner {}
        """)
        scans = [_scan_file(f, "src/Vault.sol")]
        states = build_lifecycle(scans)
        mig = [s for s in states if "Migration" in s.state]
        assert mig
        fns = mig[0].entryFunctions
        assert "emergencyWithdraw" in fns
        assert "migrate" in fns
        assert not any(".sol" in fn for fn in fns)


class TestCollectSourceFilesScope1766:
    """_collect_source_files routes through the source root and never scans
    .sol under audit-output/ (later-phase PoCs). (#1766)"""

    def test_excludes_audit_output_via_source_root(self, tmp_path):
        from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
            _collect_source_files,
        )
        src = tmp_path / "src"
        src.mkdir()
        (src / "Vault.sol").write_text("contract Vault {}")
        ao = tmp_path / "audit-output" / "p6_exploit_dev"
        ao.mkdir(parents=True)
        (ao / "Poc.sol").write_text("contract Poc {}")
        names = {f.name for f in _collect_source_files(tmp_path)}
        assert "Vault.sol" in names
        assert "Poc.sol" not in names

    def test_excludes_audit_output_at_repo_root(self, tmp_path):
        # No src/ dir → root falls back to repo; the audit-output parts guard
        # still drops the PoC.
        from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
            _collect_source_files,
        )
        (tmp_path / "Main.sol").write_text("contract Main {}")
        ao = tmp_path / "audit-output"
        ao.mkdir()
        (ao / "Poc.sol").write_text("contract Poc {}")
        names = {f.name for f in _collect_source_files(tmp_path)}
        assert "Main.sol" in names
        assert "Poc.sol" not in names


class TestArgSplitterStringLiterals1766:
    """The encodePacked arg splitter / extractor must ignore commas and parens
    inside string literals. (#1766)"""

    def test_split_top_level_args_string_literal(self):
        from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
            _split_top_level_args,
        )
        assert _split_top_level_args('"a,b", x') == ['"a,b"', ' x']
        assert _split_top_level_args('"a)b", y') == ['"a)b"', ' y']

    def test_comma_in_string_literal_no_false_collision(self, tmp_path):
        f = _write_sol(tmp_path, "Hash.sol", """
            address x;
            bytes32 h = keccak256(abi.encodePacked("a,b", x));
        """)
        scan = _scan_file(f, "src/Hash.sol")
        assert scan.encode_packed >= 1
        assert not scan.encode_packed_dynamic_collision

    def test_paren_in_string_literal_not_truncated(self, tmp_path):
        # ')' inside the literal must not end arg extraction early — the real
        # string+bytes collision must still be detected.
        f = _write_sol(tmp_path, "Hash.sol", """
            bytes data;
            bytes32 h = keccak256(abi.encodePacked("a)b", data));
        """)
        scan = _scan_file(f, "src/Hash.sol")
        assert scan.encode_packed_dynamic_collision


class TestNullNestedValues1766:
    """Explicit JSON null nested values (hand-edited/external artifacts) must
    degrade, not crash the synthesis. (#1766)"""

    def test_derive_invariants_null_accounting_model(self):
        assert derive_invariants([], {}, {"accountingModel": None}) == []

    def test_derive_invariants_null_upgrade_model(self):
        assert derive_invariants([], {"upgradeModel": None}, {}) == []

    def test_detect_gaps_null_nested_values(self):
        vf = {
            "valueCustody": None,
            "accountingModel": "shares",
            "roundingStrategy": None,
            "tokenSurface": None,
            "mevExposure": None,
            "economicParams": None,
        }
        gaps = detect_gaps({}, {}, vf)
        assert isinstance(gaps, list)

    def test_count_answered_null_nested_values(self):
        vf = {
            "valueCustody": None,
            "tokenSurface": None,
            "mevExposure": None,
            "economicParams": None,
        }
        assert count_answered({}, {}, vf, AttackSurface()) == 0

    def test_build_attack_surface_summary_null_nested_values(self):
        entries = build_attack_surface_summary(
            [],
            {"testScan": None, "unusualPatterns": None},
            {"trustBoundaries": None},
            {"valueCustody": None},
        )
        assert entries == []

    def test_run_fingerprinting_questions_null_artifacts(self, tmp_path):
        _write_sol(tmp_path, "V.sol", "contract V {}")
        result = run_fingerprinting_questions(
            tmp_path,
            scope={"target": None},
            fingerprint={"framework": None, "dependencies": None},
            actors={"trustBoundaries": None},
            value_flow={
                "valueCustody": None,
                "accountingModel": None,
                "tokenSurface": None,
                "mevExposure": None,
                "economicParams": None,
            },
        )
        assert isinstance(result, AttackSurface)


# ── Module structure ─────────────────────────────────────────────────────

def test_future_annotations_is_a_live_import():
    # #959: `from __future__ import annotations` must be a real statement, not
    # dead text inside the module docstring. A live future-import binds the
    # `annotations` name in the module namespace.
    from audit_core.phases.p1_fingerprinting import fingerprinting_questions as fq

    assert hasattr(fq, "annotations")
    assert fq.__doc__ is not None
    assert "from __future__" not in fq.__doc__


# ── P1 review round 3 regressions ──────────────────────────────────────────

class TestStateMachineGuards2810_2815:
    """14.3 must see the guard idioms and enum names real contracts use."""

    def test_custom_error_revert_counts_as_a_state_guard(self, tmp_path):
        # A state machine guarded the Solidity >=0.8.4 way — `if (state !=
        # State.Open) revert NotOpen();` — was reported as "transitions without
        # guards" and omitted from the guarded list, because only the
        # `require(state == …)` form was recognised. The artifact asserted the
        # opposite of the truth for a fully guarded contract. (#2810)
        f = _write_sol(tmp_path, "Escrow.sol", """
            enum State { Open, Closed }
            State public state;
            function close() external {
                if (state != State.Open) revert NotOpen();
                state = State.Closed;
            }
        """)
        scan = _scan_file(f, "src/Escrow.sol")
        assert scan.logic_has_state_assign
        assert scan.logic_has_state_guard
        risks = build_logic_risks([scan])
        assert not any("without guards" in r.pattern for r in risks)

    def test_unguarded_phase_enum_state_machine_is_flagged(self, tmp_path):
        # #947 widened the enum capture to Phase/Round/Epoch/Mode, but 14.3
        # still required the variable to be literally `state`/`status` and the
        # enum literally `State.`/`Status.`, so `phase = Phase.Settled;` set
        # logic_has_state_enum yet neither assignment nor guard — the file
        # landed in *neither* 14.3 list and a genuinely unguarded auction state
        # machine was silently skipped. (#2815)
        f = _write_sol(tmp_path, "Auction.sol", """
            enum Phase { Open, Bidding, Settled }
            Phase public phase;
            function settle() external { phase = Phase.Settled; }
        """)
        scan = _scan_file(f, "src/Auction.sol")
        assert scan.logic_has_state_enum
        assert scan.logic_has_state_assign
        assert not scan.logic_has_state_guard
        risks = build_logic_risks([scan])
        assert any("without guards" in r.pattern for r in risks)

    def test_guarded_phase_enum_state_machine_is_not_flagged(self, tmp_path):
        # Same non-State-named enum, but guarded — must not be flagged. (#2815)
        f = _write_sol(tmp_path, "Auction.sol", """
            enum Phase { Open, Bidding, Settled }
            Phase public phase;
            function settle() external {
                require(phase == Phase.Bidding);
                phase = Phase.Settled;
            }
        """)
        scan = _scan_file(f, "src/Auction.sol")
        assert scan.logic_has_state_assign
        assert scan.logic_has_state_guard
        risks = build_logic_risks([scan])
        assert not any("without guards" in r.pattern for r in risks)


class TestEnumMemberParsing2827:
    """Enum bodies are comment-stripped and type-qualified before becoming
    lifecycle states."""

    def test_comment_commas_do_not_become_lifecycle_states(self, tmp_path):
        # The raw enum body was split on commas, so a comma inside a trailing
        # `// accepting bids, no fills yet` comment produced two bogus states
        # ("// accepting bids", "no fills yet\n        Settled") and the real
        # member `Settled` never appeared — Phase 2 then queued a review item
        # literally named `lifecycle:// accepting bids`. (#2827)
        # `Status status;` because #3470 gates Q13 on the enum being STORED --
        # a bare enum declaration is a dispatch tag as far as this pass can
        # tell. The test is about the comment comma, not about the gate.
        f = _write_sol(tmp_path, "Book.sol", """
            enum OrderType { Buy, Sell }
            enum Status {
                Open,     // accepting bids, no fills yet
                Settled
            }
            contract Book { Status public status; }
        """)
        scan = _scan_file(f, "src/Book.sol")
        assert scan.state_enums == [
            "OrderType.Buy",
            "OrderType.Sell",
            "Status.Open",
            "Status.Settled",
        ]
        names = [s.state for s in build_lifecycle([scan])]
        assert "Status.Settled" in names
        assert not any("//" in n for n in names)

    def test_block_comment_in_enum_body_is_stripped(self, tmp_path):
        # Same defect via a `/* … */` comment carrying a comma. (#2827)
        f = _write_sol(tmp_path, "Vault.sol", """
            enum Mode { Idle, /* warm, then */ Active }
        """)
        scan = _scan_file(f, "src/Vault.sol")
        assert scan.state_enums == ["Mode.Idle", "Mode.Active"]


class TestEmptyCatchDetection2820:
    """ERROR_EMPTY_CATCH must match the catch forms Solidity actually has."""

    def test_bare_and_parameterised_empty_catches_are_detected(self, tmp_path):
        # The old regex demanded `catch ()`, which is a syntax error in
        # Solidity, so empty_catches was always 0: the textbook silent-failure
        # pattern `try oracle.getPrice() … catch {}` never produced the
        # "empty catch blocks (silent failures)" issue and Q17 lost its
        # highest-signal check on every real target. (#2820)
        f = _write_sol(tmp_path, "Oracle.sol", """
            function poke() external {
                try oracle.getPrice() returns (uint256 p) { price = p; } catch {}
                try oracle.peek() returns (uint256 q) { price = q; }
                catch (bytes memory) {}
                try oracle.read() returns (uint256 r) { price = r; }
                catch Error(string memory) {}
            }
        """)
        scan = _scan_file(f, "src/Oracle.sol")
        assert scan.empty_catches == 3
        issues = build_error_handling([scan])
        assert any("empty catch" in i.pattern for i in issues)

    def test_handled_catch_body_is_not_an_empty_catch(self, tmp_path):
        # A catch that actually handles the failure must stay unflagged. (#2820)
        f = _write_sol(tmp_path, "Oracle.sol", """
            function poke() external {
                try oracle.getPrice() returns (uint256 p) { price = p; }
                catch { revert PriceUnavailable(); }
            }
        """)
        scan = _scan_file(f, "src/Oracle.sol")
        assert scan.empty_catches == 0


class TestGovernanceExecuteGating2824:
    def test_smart_account_execute_is_not_a_timelock_bypass(self, tmp_path):
        # GOV_EXECUTE_FUNCTION matches any `execute*` function, and 10.4 was
        # gated on nothing else, so an ERC-4337 account's
        # `execute(address,uint256,bytes)` — a contract with no governance at
        # all — was reported as "Governance execute without timelock". (#2824)
        f = _write_sol(tmp_path, "Account.sol", """
            function execute(address t, uint256 v, bytes calldata d)
                external onlyOwner {}
        """)
        scan = _scan_file(f, "src/Account.sol")
        assert scan.gov_has_execute
        assert not scan.gov_has_timelock
        risks = build_governance_risks([scan])
        assert not any("without timelock" in r.pattern for r in risks)

    def test_router_execute_swap_is_not_a_timelock_bypass(self, tmp_path):
        # Same for a DEX router's `executeSwap(...)`. (#2824)
        f = _write_sol(tmp_path, "Router.sol", """
            function executeSwap(address pool, uint256 amountIn) external {}
        """)
        scan = _scan_file(f, "src/Router.sol")
        assert scan.gov_has_execute
        risks = build_governance_risks([scan])
        assert not any("without timelock" in r.pattern for r in risks)


class TestBridgeNonceGating2830:
    def test_permit_token_nonce_is_not_a_bridge_message_drop(self, tmp_path):
        # BRIDGE_NONCE_SEQ matches `_nonces`, `messageNonce` and `nonce++`, and
        # 11.5 was not gated on a bridge receiver, so a plain EIP-2612 permit
        # token with no cross-chain code whatsoever was reported with
        # "Sequential nonce without retry/non-blocking (message drop
        # risk)". (#2830)
        f = _write_sol(tmp_path, "T.sol", """
            mapping(address => uint256) private _nonces;
            function permit(address o) external {
                uint256 nonce = _nonces[o]++;
            }
        """)
        scan = _scan_file(f, "src/T.sol")
        assert scan.bridge_has_nonce_seq
        assert not scan.bridge_has_receiver
        assert build_bridge_risks([scan]) == []

    def test_soroban_nonce_without_receiver_is_not_a_bridge_risk(self, tmp_path):
        # The Rust path is worse: `_SOL_FP_NONCE_SEQ` was unanchored and
        # `bridge_has_nonblocking` is never set by `_scan_rs_file`, so every
        # Rust file containing the substring "nonce" fired 11.5. (#2830)
        from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
            _SOL_FP_NONCE_SEQ,
            _scan_rs_file,
        )

        src = tmp_path / "src"
        src.mkdir()
        f = src / "a.rs"
        f.write_text("pub fn permit(env: Env, nonce: u64) { /* replay */ }\n")
        scan = _scan_rs_file(f, "src/a.rs")
        assert not scan.bridge_has_receiver
        assert build_bridge_risks([scan]) == []
        # Word-anchored: a `nonces` map alone is not a sequential message nonce.
        assert not _SOL_FP_NONCE_SEQ.search("let nonces = Map::new(&env);")


class TestSorobanInvariants2833:
    def test_soroban_supply_invariant_is_derived_and_not_erc4626(self, tmp_path):
        # derive_invariants keyed off the camelCase names totalAssets/
        # totalSupply, which `_scan_rs_file` never produces (it captures
        # `total_supply` via _SOL_FP_SOLVENCY), while the DOTALL
        # deposit/withdraw round-trip heuristic fired on any Rust file
        # mentioning both words — so a minimal Soroban token got two
        # uncheckable ERC-4626 convertToShares/convertToAssets invariants and
        # *no* supply invariant, and those flowed into Phase 2 invariant
        # derivation and Phase 5 harness generation. (#2833)
        src = tmp_path / "src"
        src.mkdir()
        (src / "lib.rs").write_text(
            "pub fn deposit(env: Env, amount: i128) {}\n"
            "pub fn withdraw(env: Env, amount: i128) {}\n"
            "pub fn total_supply(env: Env) -> i128 { 0 }\n"
        )
        result = run_fingerprinting_questions(
            tmp_path,
            scope={"target": {"framework": "soroban"}},
            fingerprint={},
            actors={},
            value_flow={},
        )
        assert "total_supply == sum(balances) for all holders" in result.invariants
        assert not any("convertTo" in inv for inv in result.invariants)

    def test_soroban_roundtrip_needs_a_real_conversion_function(self, tmp_path):
        # With an actual share-conversion entrypoint the round-trip invariants
        # are emitted — snake_case, so they name functions that exist. (#2833)
        src = tmp_path / "src"
        src.mkdir()
        (src / "lib.rs").write_text(
            "pub fn convert_to_shares(env: Env, assets: i128) -> i128 { 0 }\n"
            "pub fn convert_to_assets(env: Env, shares: i128) -> i128 { 0 }\n"
        )
        result = run_fingerprinting_questions(
            tmp_path,
            scope={"target": {"framework": "soroban"}},
            fingerprint={},
            actors={},
            value_flow={},
        )
        assert any("convert_to_shares(convert_to_assets" in i for i in result.invariants)
        assert not any("convertTo" in inv for inv in result.invariants)

    def test_evm_invariants_are_unchanged(self, tmp_path):
        # The EVM path keeps its camelCase wording. (#2833)
        scans = [_FileScan(path="src/V.sol", solvency_vars=["totalSupply"])]
        invs = derive_invariants(scans, {}, {})
        assert "totalSupply == sum(balanceOf[i]) for all i" in invs


class TestAttackSurfaceBudget2836_2839:
    def test_error_handling_targets_survive_the_complexity_pass(self):
        # `error_files[:3]` sliced before de-duplicating: when the first three
        # candidates were already carried by the complexity pass, all three
        # slots were consumed by no-ops and the files that actually motivated
        # the check — the error-handling hot spots — never appeared in Q20 at
        # all. (#2836)
        scans = [
            _FileScan(
                path=f"src/Big{i}.sol", line_count=202,
                low_level_calls=3, external_calls=3,
            )
            for i in range(5)
        ] + [
            _FileScan(path=f"src/Err{i}.sol", line_count=10, low_level_calls=4)
            for i in range(3)
        ]
        targets = {e.target for e in build_attack_surface_summary(scans, {}, {}, {})}
        assert {"src/Err0.sol", "src/Err1.sol", "src/Err2.sol"} <= targets

    def test_aggregate_signals_are_not_truncated_by_the_cap(self):
        # 5 complexity + 3 error + 3 encoding + 3 custody + 1 trust-boundary
        # filled the 15-entry budget before the unusual-patterns and
        # zero-test-coverage entries were ever appended, so `entries[:15]` cut
        # exactly the two highest-value pointers the phase has. (#2839)
        scans = (
            [
                _FileScan(path=f"src/Big{i}.sol", line_count=202, external_calls=3)
                for i in range(5)
            ]
            + [
                _FileScan(path=f"src/Err{i}.sol", line_count=10, low_level_calls=4)
                for i in range(3)
            ]
            + [
                _FileScan(path=f"src/Enc{i}.sol", line_count=10, encode_packed=1)
                for i in range(3)
            ]
        )
        entries = build_attack_surface_summary(
            scans,
            {
                "unusualPatterns": ["assembly rebase math"],
                "testScan": {"untestedPaths": ["src/UntestedCritical.sol"]},
            },
            {"trustBoundaries": [{"actor": "admin"}]},
            {
                "valueCustody": {
                    "direct": ["src/Vault.sol", "src/Pool.sol", "src/Treasury.sol"],
                },
            },
        )
        targets = [e.target for e in entries]
        assert len(entries) == 15
        assert "trust-boundaries" in targets
        assert "unusual-patterns" in targets
        assert "src/UntestedCritical.sol" in targets


class TestMitigationsAreNotRisks2843:
    def test_mitigations_are_not_folded_into_encoding_risks(self, tmp_path):
        # Every "mitigation present" positive was appended to the same list as
        # the risks and folded into encodingRisks, where Phase 2
        # `_clusters_from_attack_surface` turns each element into a RiskCluster
        # labelled "calldata decoding mismatch / type confusion" and
        # review_planning emits an `encoding-risk:` queue entry — so three
        # correct mitigations became three fabricated encoding-risk clusters,
        # and count_answered marked Q18 answered on a target with zero real
        # encoding risk. (#2843)
        _write_sol(tmp_path, "Bridge.sol", """
            function _lzReceive(bytes calldata payload) internal {
                require(isTrustedRemote(srcChainId, _srcAddress));
            }
            function stake(uint256 amount) external {}
            function slash(address v, uint256 a) external onlyOwner {}
            function flashFee(address token, uint256 amount)
                external view returns (uint256) { return 1; }
        """)
        result = run_fingerprinting_questions(
            tmp_path, scope={}, fingerprint={}, actors={}, value_flow={},
        )
        assert [r.pattern for r in result.encodingRisks] == []


class TestExtcodesizePolarity3136:
    def test_positive_is_contract_check_is_not_an_eoa_check(self, tmp_path):
        # `require(token.isContract())` asserts the target *is* a contract — the
        # opposite of the EOA-check idiom — but the polarity-blind alternative
        # matched it, so build_evm_risks reported the file under
        # "extcodesize/code.length == 0 as EOA check (bypassable in
        # constructor)", a claim that is false for that code. (#3136)
        f = _write_sol(tmp_path, "Registry.sol", """
            function register(address token) external {
                require(token.isContract(), "not a contract");
            }
        """)
        scan = _scan_file(f, "src/Registry.sol")
        assert not scan.evm_extcodesize_check
        risks = build_evm_risks([scan])
        assert not any("bypassable in constructor" in r.pattern for r in risks)

    def test_negated_is_contract_still_detected(self, tmp_path):
        # The genuine EOA idiom must keep firing in both spellings. (#3136)
        f = _write_sol(tmp_path, "Guard.sol", """
            require(!Address.isContract(msg.sender));
        """)
        assert _scan_file(f, "src/Guard.sol").evm_extcodesize_check
        g = _write_sol(tmp_path, "Guard2.sol", """
            require(isContract(msg.sender) == false, "no contracts");
        """)
        assert _scan_file(g, "src/Guard2.sol").evm_extcodesize_check


class TestMsgValueLoopHeaderNesting3138:
    def test_loop_header_with_a_call_is_still_a_loop(self, tmp_path):
        # `[^)]*` could not span the nested paren pair in `i < count()`, so the
        # header never reached the `{` and the msg.value-in-loop check skipped a
        # genuine value-duplication bug — the very same loop written
        # `i < to.length` was detected, making the finding depend on an
        # irrelevant syntactic detail. (#3138)
        f = _write_sol(tmp_path, "Payer.sol", """
            function pay(address[] calldata to) external payable {
                for (uint256 i = 0; i < count(); i++) {
                    payable(to[i]).transfer(msg.value);
                }
            }
        """)
        scan = _scan_file(f, "src/Payer.sol")
        assert scan.evm_msg_value_in_loop
        risks = build_evm_risks([scan])
        assert any("msg.value" in r.pattern and "loop" in r.pattern for r in risks)

    def test_while_header_with_a_call_is_still_a_loop(self, tmp_path):
        # Same defect on the `while` spelling. (#3138)
        f = _write_sol(tmp_path, "Drain.sol", """
            function drain() external payable {
                while (i < queue.length()) {
                    _send(msg.value);
                }
            }
        """)
        assert _scan_file(f, "src/Drain.sol").evm_msg_value_in_loop

    def test_msg_value_before_loop_is_still_not_a_risk(self, tmp_path):
        # Widening the header must not turn the correct pre-loop check into a
        # false positive. (#3138)
        f = _write_sol(tmp_path, "Batch.sol", """
            function batchMint(uint256 count) external payable {
                require(msg.value >= price * count);
                for (uint256 i = 0; i < items.length(); i++) {
                    _mint(msg.sender, i);
                }
            }
        """)
        assert not _scan_file(f, "src/Batch.sol").evm_msg_value_in_loop


class TestSensitiveParamPrefix3140:
    def test_suffixed_swap_and_bid_names_are_matched(self, tmp_path):
        # The alternation required the function name to end exactly at `bid`/
        # `swap`, so the standard spellings every real DEX and auction uses
        # (`swapExactTokensForTokens`, `placeBidFor`) never set
        # info_has_sensitive_param and Q15.3 never flagged the most
        # front-runnable functions in the protocol. (#3140)
        f = _write_sol(tmp_path, "Router.sol", """
            function swapExactTokensForTokens(uint256 amountIn, uint256 amountOutMin)
                external returns (uint256) {}
        """)
        scan = _scan_file(f, "src/Router.sol")
        assert scan.info_has_sensitive_param
        risks = build_info_disclosure_risks([scan])
        assert any("front-runnable" in r.pattern for r in risks)

        g = _write_sol(tmp_path, "Auction.sol", """
            function placeBidFor(uint256 auctionId, uint256 amount) external {}
        """)
        assert _scan_file(g, "src/Auction.sol").info_has_sensitive_param


class TestMigrationEntryFunctions3142:
    def test_comment_word_is_not_a_lifecycle_entry_function(self, tmp_path):
        # The loose keyword regex matched the nouns/adjectives `migration`,
        # `deprecated`, `shutdown` and every match was written to
        # LifecycleState.entryFunctions, so a contract carrying only the NatSpec
        # line `/// @notice deprecated, use V2` produced an
        # Emergency/Migration state whose entry "function" was a comment word —
        # a lifecycle state that does not exist, which Phase 2 review_planning
        # then turned into a review-queue entry. (#3142)
        f = _write_sol(tmp_path, "Old.sol", """
            /// @notice deprecated, use V2
            contract Old {
                function totalSupply() external view returns (uint256) {}
            }
        """)
        scan = _scan_file(f, "src/Old.sol")
        assert scan.migration_funcs == []
        states = build_lifecycle([scan])
        assert not any("Migration" in s.state for s in states)

    def test_declared_migration_functions_still_populate_entry_functions(self, tmp_path):
        # Real migration/emergency declarations must still be captured. (#3142)
        f = _write_sol(tmp_path, "Vault.sol", """
            function migrateTo(address newVault) external onlyOwner {}
            function emergencyWithdraw() external onlyOwner {}
            function shutdown() external onlyOwner {}
        """)
        scan = _scan_file(f, "src/Vault.sol")
        states = build_lifecycle([scan])
        mig = [s for s in states if "Migration" in s.state]
        assert mig
        assert set(mig[0].entryFunctions) == {
            "migrateTo", "emergencyWithdraw", "shutdown",
        }
        assert mig[0].files == ["src/Vault.sol"]


class TestGuardianRoleConstants3144:
    def test_openzeppelin_role_constants_are_a_guardian_dependency(self, tmp_path):
        # The pattern was case-sensitive lowercase, but the dominant real
        # spelling is the uppercase AccessControl role constant, so an OZ
        # contract guarding pause() with `onlyRole(PAUSER_ROLE)` produced
        # liveness_guardian=False and Q15 omitted the guardian-pauser
        # LivenessDependency entirely — the availability dependency on the
        # emergency responder went unrecorded. (#3144)
        f = _write_sol(tmp_path, "Vault.sol", """
            bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");
            function pause() external onlyRole(PAUSER_ROLE) { _pause(); }
        """)
        scan = _scan_file(f, "src/Vault.sol")
        assert scan.liveness_guardian
        deps = build_liveness_deps([scan])
        assert any(d.actor == "guardian-pauser" for d in deps)

    def test_guardian_role_constant_is_matched(self, tmp_path):
        # GUARDIAN_ROLE is the same spelling problem. (#3144)
        f = _write_sol(tmp_path, "Gov.sol", """
            bytes32 public constant GUARDIAN_ROLE = keccak256("GUARDIAN_ROLE");
        """)
        assert _scan_file(f, "src/Gov.sol").liveness_guardian


class TestMulticallWordBoundary3146:
    def test_multi_line_delegatecall_is_detected(self, tmp_path):
        # The single trailing `\b` sat immediately after `(`, so the
        # delegatecall/batch branches only matched when the next character was a
        # word character; the standard multi-line proxy/batch idiom left
        # has_multicall False and build_encoding_risks never emitted the
        # msg.value-reuse-in-delegatecall-loop risk for a contract that does
        # exactly that. (#3146)
        f = _write_sol(tmp_path, "Proxy.sol", """
            function forward(bytes calldata data) external {
                (bool ok, bytes memory r) = impl.delegatecall(
                    data
                );
            }
        """)
        scan = _scan_file(f, "src/Proxy.sol")
        assert scan.has_multicall
        assert any("multicall" in r.pattern for r in build_encoding_risks([scan]))

    def test_space_after_paren_is_detected(self, tmp_path):
        # `delegatecall( data)` failed the same way. (#3146)
        f = _write_sol(tmp_path, "Proxy2.sol", """
            impl.delegatecall( data);
        """)
        assert _scan_file(f, "src/Proxy2.sol").has_multicall

    def test_plain_multicall_still_detected(self, tmp_path):
        f = _write_sol(tmp_path, "Router.sol", """
            function multicall(bytes[] calldata data) external {}
        """)
        assert _scan_file(f, "src/Router.sol").has_multicall


class TestQuorumSnapshotGrouping3148:
    def test_erc20_snapshot_without_governance_is_not_a_quorum(self, tmp_path):
        # The ungrouped `|` split the whole pattern, so the bare `snapshot\\s*\\(`
        # branch matched any snapshot() call: an OpenZeppelin ERC20Snapshot token
        # with no governance whatsoever set gov_quorum_snapshot=True and
        # build_governance_risks emitted "Quorum based on snapshot (less
        # manipulable)" — a governance verdict about a contract that has no
        # quorum. (#3148)
        f = _write_sol(tmp_path, "Token.sol", """
            function snapshot() external onlyOwner { _snapshot(); }
        """)
        scan = _scan_file(f, "src/Token.sol")
        assert not scan.gov_quorum_snapshot
        assert not any(
            "snapshot" in r.pattern for r in build_governance_risks([scan])
        )

    def test_real_snapshot_quorum_still_detected(self, tmp_path):
        # Both in-context spellings must keep firing. (#3148)
        f = _write_sol(tmp_path, "Gov.sol", """
            uint256 public quorum = snapshotTotalSupply;
        """)
        assert _scan_file(f, "src/Gov.sol").gov_quorum_snapshot
        g = _write_sol(tmp_path, "Gov2.sol", """
            uint256 quorum = token.snapshot(blockNumber) / 4;
        """)
        assert _scan_file(g, "src/Gov2.sol").gov_quorum_snapshot


class TestNoReceiveNeedsEthEvidence3150:
    def test_erc20_only_contract_is_not_an_error_handling_issue(self, tmp_path):
        # external_calls counts `.transfer(`/`.send(` as well as low-level calls,
        # so any contract calling `token.transfer(...)` without a receive() — the
        # correct shape for an ERC-20-only vault that should not accept ETH — was
        # listed under "contracts with external calls but no receive()", and the
        # [:10] truncation then reported an arbitrary ten of them. (#3150)
        f = _write_sol(tmp_path, "TokenVault.sol", """
            function withdraw(address to, uint256 amt) external {
                token.transfer(to, amt);
            }
        """)
        scan = _scan_file(f, "src/TokenVault.sol")
        assert scan.external_calls > 0
        assert not scan.handles_eth
        patterns = [i.pattern for i in build_error_handling([scan])]
        assert not any("no receive()" in p for p in patterns)

    def test_eth_handling_contract_without_receive_is_still_flagged(self, tmp_path):
        # A contract that genuinely deals in ETH and declares no receive() keeps
        # the issue — the gate withholds the guess, it does not disable the
        # check. (#3150)
        f = _write_sol(tmp_path, "EthVault.sol", """
            function payout(address payable to) external payable {
                to.transfer(msg.value);
            }
        """)
        scan = _scan_file(f, "src/EthVault.sol")
        assert scan.handles_eth
        patterns = [i.pattern for i in build_error_handling([scan])]
        assert any("no receive()" in p for p in patterns)


class TestFunctionalCoreSplit3243:
    def test_solidity_rules_run_on_text_without_touching_the_filesystem(self):
        # The Q5/Q13-Q18/Q20 rules used to sit behind `path.read_text()`, so a
        # detector could only be exercised by writing a .sol file to tmp_path —
        # which is how a dead pattern can survive review unnoticed. The pure
        # `scan_text` core takes source text directly. (#3243)
        scan = scan_text(
            """
            function requestWithdraw(uint256 amount) external {}
            function claimWithdrawal(uint256 id) external {}
            uint256 public quorum = totalSupply();
            """,
            "src/Vault.sol",
        )
        assert scan.path == "src/Vault.sol"
        assert len(scan.async_withdrawal) >= 1
        assert scan.gov_quorum_totalsupply
        assert scan.line_count > 1

    def test_rust_rules_run_on_text_without_touching_the_filesystem(self):
        # Same split for the Soroban scanner: the Rust rules (including the
        # #[cfg(test)] stripping) are reachable from a string. (#3243)
        scan = scan_rs_text(
            """
            pub fn set_paused(e: Env, p: bool) {}
            #[cfg(test)]
            mod test { fn helper() { env.invoke_contract(&id, &sym, args); } }
            """,
            "src/lib.rs",
        )
        assert scan.path == "src/lib.rs"
        assert scan.has_pause
        # The invoke sits inside the stripped test module, so it is not counted.
        assert scan.external_calls == 0

    def test_pure_core_matches_the_file_shell(self, tmp_path):
        # The shell must be a pure read-and-delegate: scanning a file and
        # scanning its text produce the same _FileScan apart from nothing. (#3243)
        source = """
            function lzReceive(uint16 srcChainId, bytes calldata payload) external {}
            function claimWithdrawal(uint256 id) external {}
        """
        f = _write_sol(tmp_path, "Bridge.sol", source)
        assert _scan_file(f, "src/Bridge.sol") == scan_text(source, "src/Bridge.sol")

    def test_unreadable_file_still_degrades_to_an_empty_scan(self, tmp_path):
        # Graceful degradation survives the split: a file that cannot be read
        # contributes an empty scan rather than raising out of the phase. (#3243)
        missing = tmp_path / "src" / "Gone.sol"
        scan = _scan_file(missing, "src/Gone.sol")
        assert scan == _FileScan(path="src/Gone.sol")
        assert scan.line_count == 0


class TestFileScanMutableBuilderMarker3240:
    def test_filescan_is_marked_as_a_mutable_builder(self):
        # _FileScan is assembled field-by-field across ~120 assignments, so it
        # is a builder and not a frozen value object — AGENTS.md (#2046)
        # requires the `# mutable builder:` marker so a reader can tell the
        # mutability was a decision rather than an oversight. (#3240)
        import inspect

        from audit_core.phases.p1_fingerprinting import fingerprinting_questions as fq

        src = inspect.getsource(fq)
        head = src.split("class _FileScan:")[0]
        decl = head.rsplit("@dataclass", 1)[0]
        assert "# mutable builder:" in decl.rsplit("\n\n", 1)[-1]
        # It must stay mutable — freezing it would break the accumulator.
        assert not fq._FileScan.__dataclass_params__.frozen


# ── the attack surface must count the calls a contract actually makes (#3311)

_SAFE_ERC20_BRIDGE = """
pragma solidity ^0.6.6;
contract Gravity {
    function submitBatch(address t, address to, uint256 a) public {
        IERC20(t).safeTransfer(to, a);
        IERC20(t).safeTransfer(msg.sender, a);
    }
    function submitLogicCall(address logic, bytes memory payload) public {
        Address.functionCall(logic, payload);
    }
    function sendToCosmos(address t, uint256 a) public {
        IERC20(t).safeTransferFrom(msg.sender, address(this), a);
    }
    function _internal(uint256 a) private returns (uint256) { return a; }
}
"""


class TestExternalCallCounting:
    def test_safe_erc20_and_address_helpers_are_external_calls(self):
        """Counting only `.call(`/`.transfer(` missed the whole modern idiom, so
        a bridge whose six SafeERC20 payouts and one Address.functionCall ARE the
        attack surface was ranked "0 external calls" and dropped to medium."""
        from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
            count_external_calls,
        )
        assert count_external_calls(_SAFE_ERC20_BRIDGE) == 4

    def test_a_call_through_a_cast_is_counted_once(self):
        from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
            count_external_calls,
        )
        # Both patterns match this one expression; it is one call site.
        assert count_external_calls("IERC20(t).safeTransfer(to, a);") == 1

    def test_control_flow_keywords_are_not_read_as_casts(self):
        from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
            count_external_calls,
        )
        assert count_external_calls("if (a > b) { x = 1; }") == 0
        assert count_external_calls("require(ok, 'no');") == 0


class TestAttackSurfaceEntryFunctions:
    def test_entry_points_are_function_names_not_paths(self):
        """A file-level ranking still has to name its entry points: with only a
        path the Phase-2 flow-spec matcher had nothing to bind to."""
        from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
            entry_functions,
        )
        fns = entry_functions(_SAFE_ERC20_BRIDGE)
        assert fns == ["submitBatch()", "submitLogicCall()", "sendToCosmos()"]
        # private/internal helpers are not attacker-reachable
        assert "_internal()" not in fns
        # names, never paths (#1766)
        assert not any("/" in f or f.endswith(".sol") for f in fns)


# ── #3470 — a dispatch tag is not a lifecycle ─────────────────────────────


class TestOnlyStoredEnumsAreLifecycles:
    """Q13 captured every enum declaration. On a Balancer-derived AMM that made
    `JoinKind` / `ExitKind` / `SwapKind` -- discriminators decoded out of a
    `userData` blob to pick a code path -- into lifecycle states, and
    spec_reconstruction turned each into an invariant constraining no state
    variable. 12 of the target's 31 invariants were that noise."""

    BALANCER = """
    library StablePoolUserDataHelpers {
        enum JoinKind { INIT, EXACT_TOKENS_IN_FOR_BPT_OUT }
        enum ExitKind { EXACT_BPT_IN_FOR_TOKENS_OUT, BPT_IN_FOR_EXACT_TOKENS_OUT }
        enum SwapKind { GIVEN_IN, GIVEN_OUT }
        function joinKind(bytes memory self) internal pure returns (JoinKind) {
            JoinKind kind = abi.decode(self, (JoinKind));
            return kind;
        }
        function onSwap(SwapKind kind, uint256 amt) internal pure returns (uint256) {
            if (kind == SwapKind.GIVEN_IN) { return amt; }
            return amt;
        }
    }
    """

    AUCTION = """
    contract Auction {
        enum Phase { Open, Settled }
        Phase public phase;
        function settle() external { phase = Phase.Settled; }
    }
    """

    STRUCT_FIELD = """
    contract Escrow {
        enum Status { Pending, Released }
        struct Deal { Status status; uint256 amount; }
        mapping(uint256 => Deal) public deals;
    }
    """

    def test_a_decode_target_is_not_stored(self):
        assert stored_enum_types(
            self.BALANCER, ["JoinKind", "ExitKind", "SwapKind"]) == []

    def test_a_state_variable_is_stored(self):
        assert stored_enum_types(self.AUCTION, ["Phase"]) == ["Phase"]

    def test_a_struct_field_is_stored(self):
        # The struct is the state; the enum lives between transactions.
        assert stored_enum_types(self.STRUCT_FIELD, ["Status"]) == ["Status"]

    def test_an_enum_named_only_in_a_comment_is_not_stored(self):
        src = "contract C {\n // Phase phase; would be nice\n}\n"
        assert stored_enum_types(src, ["Phase"]) == []

    def test_the_lifecycle_drops_the_dispatch_tags(self, tmp_path):
        repo = tmp_path / "proto"
        (repo / "contracts").mkdir(parents=True)
        (repo / "contracts" / "Helpers.sol").write_text(self.BALANCER)
        (repo / "contracts" / "Auction.sol").write_text(self.AUCTION)
        scans = [_scan_file(p, str(p.relative_to(repo))) for p in
                 sorted((repo / "contracts").glob("*.sol"))]
        states = [s.state for s in build_lifecycle(scans)]
        assert "Phase.Settled" in states
        assert not [s for s in states if s.startswith(
            ("JoinKind", "ExitKind", "SwapKind"))]

    def test_an_enum_stored_in_another_file_still_counts(self, tmp_path):
        # Declared in a library, stored by the contract that imports it -- the
        # routine layout, and why the stored set is taken across all scans.
        repo = tmp_path / "proto"
        (repo / "contracts").mkdir(parents=True)
        (repo / "contracts" / "Types.sol").write_text(
            "library Types { enum Phase { Open, Settled } }\n")
        (repo / "contracts" / "Auction.sol").write_text(
            "contract Auction { Phase public phase; }\n")
        scans = [_scan_file(p, str(p.relative_to(repo))) for p in
                 sorted((repo / "contracts").glob("*.sol"))]
        assert "Phase.Settled" in [s.state for s in build_lifecycle(scans)]


class TestMonorepoVendoredTreesAreNotLifecycle3702:
    """A dependency root one level down is still a dependency root. (#3702)

    `_collect_source_files` excluded `lib`/`node_modules` only when they sat at
    the REPO ROOT, tested with `is_relative_to`. Citrea is a monorepo, so its
    dependency roots are `token-bridge/lib/` and `system-contracts/lib/`, and
    every vendored .sol was scanned as first-party source. Q13 published 17
    lifecycle states belonging to forge-std's cheatcode ABI, OpenZeppelin's
    RefundEscrow example and LayerZero's PriceFeed; p2 turned each terminal one
    into an invariant, so 20 of 129 entries in the set p5 must DECIDE were not
    properties of the client's protocol at all.
    """

    def _fixture(self, tmp_path):
        src = tmp_path / "token-bridge" / "src"
        src.mkdir(parents=True)
        (src / "Bridge.sol").write_text(
            "contract Bridge {\n"
            "    enum Phase { Pending, Settled }\n"
            "    Phase public phase;\n"
            "    function settle() external { phase = Phase.Settled; }\n"
            "}\n"
        )
        vm = tmp_path / "token-bridge" / "lib" / "forge-std" / "src"
        vm.mkdir(parents=True)
        (vm / "Vm.sol").write_text(
            "interface VmSafe {\n"
            "    enum AccountAccessKind { Call, DelegateCall, Resume }\n"
            "    enum BroadcastTxType { Call, Create, Create2 }\n"
            "    struct AccountAccess { AccountAccessKind kind; "
            "BroadcastTxType txType; }\n"
            "}\n"
        )
        oz = tmp_path / "token-bridge" / "lib" / "oz" / "contracts" / "utils"
        oz.mkdir(parents=True)
        (oz / "RefundEscrow.sol").write_text(
            "contract RefundEscrow {\n"
            "    enum State { Active, Refunding, Closed }\n"
            "    State private _state;\n"
            "    function state() public view returns (State) { return _state; }\n"
            "}\n"
        )
        return tmp_path

    def test_nested_dependency_root_is_not_scanned(self, tmp_path):
        from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
            _collect_source_files,
        )
        repo = self._fixture(tmp_path)
        rels = {str(f.relative_to(repo)) for f in _collect_source_files(repo)}
        assert rels == {"token-bridge/src/Bridge.sol"}

    def test_vendored_enums_do_not_become_lifecycle_states(self, tmp_path):
        from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
            _collect_source_files,
            _scan_file,
            build_lifecycle,
        )
        repo = self._fixture(tmp_path)
        scans = [_scan_file(f, str(f.relative_to(repo)))
                 for f in _collect_source_files(repo)]
        states = {s.state for s in build_lifecycle(scans)}
        assert "Phase.Pending" in states
        assert "Phase.Settled" in states
        assert not any(
            s.startswith(("AccountAccessKind.", "BroadcastTxType.", "State."))
            for s in states
        ), states

    def test_an_inscope_entry_still_outranks_the_directory_name(self, tmp_path):
        # #3514: a segment the engagement actually audits is not an exclusion on
        # this target. Guards the scope argument the fix threads through.
        from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
            _collect_source_files,
        )
        repo = self._fixture(tmp_path)
        mocks = repo / "token-bridge" / "src" / "mocks"
        mocks.mkdir()
        (mocks / "Shim.sol").write_text("contract Shim {}\n")
        assert not any(
            "mocks" in str(f) for f in _collect_source_files(repo))
        scope = {"inScope": ["token-bridge/src/mocks/Shim.sol"]}
        rels = {str(f.relative_to(repo))
                for f in _collect_source_files(repo, scope)}
        assert "token-bridge/src/mocks/Shim.sol" in rels
