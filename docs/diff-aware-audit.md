# Diff-aware / incremental audit (`--since` / `--until`)

Scope a run to only the files changed between two commits — huge for re-audits
and for auditing a PR's diff in CI. The provenance phase already tracks commits,
so this reuses `git` to compute the changed set.

## What it does

`scope-recon --since <ref>` narrows `scope.inScope` to the **Solidity files that
changed** since `<ref>`, so every downstream phase (which reads `inScope`)
automatically operates on just the diff.

- `--since <ref>` — base git ref (commit / tag / branch). Required to enable it.
- `--until <ref>` — optional end ref; defaults to the working tree.

Changed files are computed with `git diff --name-only <since>[..<until>]`. A bad
ref degrades gracefully (empty change set) rather than crashing the phase.

## Commands

| Command | Purpose |
|---|---|
| `audit-core scope-recon <repo> --since <ref> [--until <ref>]` | Narrow scope to changed Solidity files |

## Output

The written `scope.json` has:

- **`inScope`** narrowed to the intersection of the original scope and the
  changed Solidity files, and
- a **`diffScope`** note recording the base/head refs, the changed Solidity set
  (`changedFiles`), and `narrowedFrom` / `narrowedTo` counts.

```json
"diffScope": {
  "since": "v1.2.0",
  "until": "",
  "changedFiles": ["src/Vault.sol", "src/Oracle.sol"],
  "narrowedFrom": 40,
  "narrowedTo": 2
}
```

## Notes

Only Solidity files are included in `changedFiles` — a changed `README.md` or
config file won't pull unrelated review work into scope. Run a normal
`scope-recon` (no `--since`) for a full audit.
