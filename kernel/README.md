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
bash kernel/build.sh            # build + install + verify (python3 by default)
bash kernel/build.sh python3.12 # ...or against a specific interpreter
```

Then `audit_core.kernel.is_available()` returns `True` and
`audit-core doctor` reports the kernel as **native** instead of **fallback**.

Use the script rather than a bare maturin invocation — two things bite otherwise:

* **`maturin develop` installs into the *active virtualenv*.** audit-core is
  normally driven without one (`.mcp.json` runs plain `python3` with
  `PYTHONPATH=src`), so that recipe can succeed and still leave the shim on the
  fallback path.
* **The wheel is not laid out the way `module-name` implies.** maturin cannot
  see the `audit_core` package — it lives in `../src`, outside this crate — so
  it emits a *top-level* `_kernel/` instead of `audit_core/_kernel`. Installing
  that wheel gives you `import _kernel`, never `import audit_core._kernel`. The
  script copies the extension to the path the shim imports.

`pyo3` must stay at a version that supports your interpreter: 0.22 refuses to
build against Python 3.14 ("newer than PyO3's maximum supported version 3.13").

A long-running MCP server imports the shim once at startup, so it keeps
reporting `fallback` until restarted. Check a fresh process instead:

```bash
PYTHONPATH=src python3 -c "from audit_core import kernel; print(kernel.kernel_info())"
```

## Scope of the scaffold

This lands the embedding, the build/distribution story, and one seam function
(`strip_noncode`) whose semantics match the Python fallback byte-for-byte. The
precise Solidity/Yul lexer + typed AST lands with #2054; later children (fact
extraction #2055, incremental diff-review #2057) migrate one analysis at a time
behind the shim.
