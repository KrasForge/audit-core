#!/usr/bin/env bash
# Build the optional native kernel and install it where the shim imports it.
#
# `maturin develop` (the recipe README.md used to give on its own) installs into
# an *active virtualenv*. audit-core is normally driven without one — the MCP
# server in .mcp.json runs plain `python3` with PYTHONPATH=src — so that recipe
# left `audit_core.kernel` on the fallback path even after a successful build.
#
# The wheel also does not lay itself out the way `[tool.maturin] module-name =
# "audit_core._kernel"` implies: maturin cannot see the `audit_core` package
# (it lives in ../src, outside this crate), so it emits a *top-level* `_kernel/`
# package. Installing that wheel gives `import _kernel`, never
# `import audit_core._kernel`, and the shim keeps falling back. This script
# copies the extension to the path the shim actually imports.
#
# Usage:  bash kernel/build.sh [python]      (default: python3)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(dirname "$here")"
py="${1:-python3}"

if ! command -v maturin >/dev/null 2>&1; then
    echo "maturin not found — install it with: pipx install maturin" >&2
    exit 1
fi

interp="$(command -v "$py")"
echo "==> building audit-core-kernel for $interp"
maturin build --release --manifest-path "$here/Cargo.toml" --interpreter "$interp"

echo "==> installing the extension into src/audit_core/"
"$interp" - "$here" "$repo" <<'PY'
import glob, pathlib, shutil, sys, sysconfig, zipfile

here, repo = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
tag = sysconfig.get_config_var("EXT_SUFFIX")          # e.g. .cpython-314-x86_64-linux-gnu.so

wheels = sorted(glob.glob(str(here / "target" / "wheels" / "*.whl")),
                key=lambda p: pathlib.Path(p).stat().st_mtime)
if not wheels:
    sys.exit("no wheel produced under kernel/target/wheels/")

with zipfile.ZipFile(wheels[-1]) as z:
    members = [n for n in z.namelist() if n.endswith(".so") or n.endswith(".pyd")]
    if not members:
        sys.exit(f"no extension module inside {wheels[-1]}")
    dest = repo / "src" / "audit_core" / f"_kernel{tag}"
    with z.open(members[0]) as src, open(dest, "wb") as out:
        shutil.copyfileobj(src, out)
print(f"    {dest}")
PY

echo "==> verifying"
PYTHONPATH="$repo/src" "$interp" -c "
from audit_core import kernel
info = kernel.kernel_info()
print('   ', info)
assert info['backend'] == 'native', 'kernel still reports the fallback path'
print('    OK — audit-core doctor / tools_report will now report \"native\"')
"

cat <<'EOF'

Note: a long-running audit-core MCP server imported the shim at startup and will
keep reporting "fallback" until it is restarted (/mcp in Claude Code).
EOF
