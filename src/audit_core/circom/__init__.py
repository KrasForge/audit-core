"""Circom ZK-circuit ecosystem pack.

The engine's phases are EVM/Solidity-native and every ZK tool in them reads the
*verifier* — the Solidity that consumes a proof. This pack is the front half for
a target whose audited artifact is the **circuit**: fingerprint, threat model and
detection over `*.circom`, bridged into the reused p7 → p10 back half.

A circuit is not a contract, so the pack shares none of the DeFi check vocabulary
the chain packs carry (reentrancy, oracles, vault shares, MEV have no meaning in
a constraint system). Its bug classes are soundness ones: a witness the author
did not intend can satisfy the constraints. (#3706)
"""
