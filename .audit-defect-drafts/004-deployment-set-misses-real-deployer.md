---
title: "p0: `deployment_set` misses the real CREATE2 deployer and lists an undeployable interface as a factory"
labels: bug
---

## What happened

Offline run (no RPC) on a beacon-proxy protocol returned:

```json
{
  "factories": [
    "ICurveVotingEscrow.sol",
    "IMochiVaultFactory.sol",
    "MochiVaultFactory.sol",
    "BeaconProxyDeployer.sol"
  ],
  "proxyImplementationPairs": [],
  "notes": "source proxy shapes: beacon"
}
```

So: 4 factories, one of which is a pure external interface, and the contract that actually mints
every proxy is absent.

## Expected

- `Create2BeaconMaker.sol` listed as a factory. It is THE CREATE2 deployer: its constructor returns
  EIP-1167-style beacon-proxy runtime code, and it is what `BeaconProxyDeployer` CREATE2s.
- `Beacon.sol` listed as the beacon.
- `ICurveVotingEscrow.sol` NOT listed. It is a pure external interface with no deploy path.
- `proxyImplementationPairs` carrying the statically-derivable
  `MochiVaultFactory.beacon -> MochiVaultFactory.template` edge. That edge needs no RPC.

## Repro

Target: Web3Bugs `042_mochi-contest` at
`/home/ik/audit-targets/web3bugs/targets/042_mochi-contest/code`, 67 `.sol` files across
`projects/{mochi-core,mochi-cssr,mochi-library}`.

```
deployment_set(repo="<target>", output_dir="<target>-audit-output")   # offline, no rpc
```

Read `p0_scoping/deployment-set.json` → `factories`, `proxyImplementationPairs`; compare against
`Create2BeaconMaker.sol`, `BeaconProxyDeployer.sol`, `Beacon.sol` and `MochiVaultFactory.sol` in
the source.

## Why it matters

Pinning the upgrade surface is Phase 0's core deliverable. The artifact names a contract it cannot
deploy from and omits the contract that mints every proxy, so the p1 fingerprint and the p4
upgradeability lane start from a wrong map of the system. A reviewer following this artifact reads
the wrong deployer, and `proxyImplementationPairs: []` reads as "no proxy/impl relationship exists"
on a protocol that is entirely beacon-proxied.

Related, both closed and neither covering this: #2579 (factory child enumeration unreachable) and
#2753 (p1 `abi_fingerprint` beacon detection over-fires on any `implementation()` getter).
