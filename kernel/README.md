# audit-core-kernel (optional native accelerator)

The Rust spine of the kernel track (#2052). It compiles, via **PyO3** +
**maturin**, to a Python extension module `audit_core._kernel`, driven through
the pure-Python shim [`audit_core.kernel`](../src/audit_core/kernel.py).

## It is optional

Building this crate is **never required**. The `audit_core.kernel` shim imports
`audit_core._kernel` if present and otherwise routes to the existing regex /
`_solparse` path, so a machine without the compiled wheel keeps working
unchanged — the framework's "degrade with a reason, never crash" contract. The
main `audit-core` package stays pure-Python (hatchling); this is a separate,
opt-in build.

## Building it

```bash
cd kernel
maturin develop --release     # build + install into the active venv
# or
maturin build --release       # produce a wheel under target/wheels/
```

Then `audit_core.kernel.is_available()` returns `True` and
`audit-core doctor` reports the kernel as **native** instead of **fallback**.

## Scope of the scaffold

This lands the embedding, the build/distribution story, and one seam function
(`strip_noncode`) whose semantics match the Python fallback byte-for-byte. The
precise Solidity/Yul lexer + typed AST lands with #2054; later children (fact
extraction #2055, incremental diff-review #2057) migrate one analysis at a time
behind the shim.
