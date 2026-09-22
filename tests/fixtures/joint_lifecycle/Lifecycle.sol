// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Requests {
    mapping(uint256 => bool) public opened;
    mapping(uint256 => bool) public cancelled;
    Escrow public escrow;

    constructor(Escrow target) { escrow = target; }

    function open(uint256 id) external {
        require(!opened[id]);
        opened[id] = true;
        escrow.fund(id);
    }

    function cancel(uint256 id) external {
        require(opened[id]);
        require(!cancelled[id]);
        cancelled[id] = true;
        // FIX: escrow.cancel(id);
    }
}

contract Escrow {
    mapping(uint256 => bool) public active;
    mapping(uint256 => bool) public settled;
    Requests public requests;

    constructor(Requests manager) { requests = manager; }

    function fund(uint256 id) external {
        require(msg.sender == address(requests));
        require(!active[id]);
        active[id] = true;
    }

    function cancel(uint256 id) external {
        require(msg.sender == address(requests));
        require(active[id]);
        active[id] = false;
    }

    function settle(uint256 id) external {
        require(active[id]);
        active[id] = false;
        settled[id] = true;
    }
}
