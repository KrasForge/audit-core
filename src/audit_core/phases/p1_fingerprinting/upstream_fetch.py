"""Materialise a fork base's upstream tree so the delta stage has something to diff.

The registry is a *lineage registry*: it records what an upstream is and where to
get it, not a vendored copy. Vendoring cannot scale — the corpus shipped three
bases and exactly one source snapshot, so ``base_source`` returned None for
almost every identification and ``fork-delta.json`` carried a correct attribution
with an empty ``reviewOrder``. The p4 lead ranking that consumes that queue then
silently degraded to unranked, with nothing recording that a ranking was meant to
exist.

Fetching is **on by default** and degrades gracefully: no network, no ``git``, an
unreachable host or a bad ref all return None, and the caller reports the base as
having no available source rather than failing the phase. Set
``AUDIT_CORE_OFFLINE=1`` to disable it entirely.

Reproducibility is preserved by recording the *resolved commit* on the result:
resolution is live, but the artefact says exactly which tree the delta was taken
against, so a later run can be pinned to it.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

# A clone that hangs would stall the phase; these are small repos over HTTPS.
_CLONE_TIMEOUT = 180
_GIT_TIMEOUT = 60

# Deep enough to reach a dated ref in an active repo, shallow enough to stay fast.
_CLONE_DEPTH = 400


@dataclass(frozen=True, slots=True)
class ResolvedUpstream:
    """A materialised upstream checkout."""

    tree: Path
    commit: str
    ref: str

    def read(self, rel_path: str) -> str | None:
        """Read a file from the checkout, or None when it is absent/unreadable."""
        if not rel_path:
            return None
        target = (self.tree / rel_path).resolve()
        # A registry descriptor is repo data, but it is still input: keep reads
        # inside the checkout so a crafted `path` cannot walk out of the cache.
        try:
            target.relative_to(self.tree.resolve())
        except ValueError:
            return None
        try:
            return target.read_text(errors="ignore") if target.is_file() else None
        except OSError:
            return None


_COMMITISH_RE = __import__("re").compile(r"^[0-9a-f]{7,40}$")


def preferred_ref(version: str, default_ref: str = "") -> str:
    """The ref a base should be fetched at, pin first.

    ``version`` identifies the tree a descriptor's surfaces were taken from, so
    when it is a commit-ish it *is* the pin and must win. Preferring
    ``defaultRef`` instead floats the diff to the upstream's current head: on
    Compound that resolved ``master`` (two years of drift past the audited
    snapshot), which both deleted the ``ComptrollerG5.sol`` the fork actually
    derives from and inflated every surviving file's delta with upstream's own
    later evolution — the exact noise a pinned base exists to remove.

    ``defaultRef`` remains the answer for a base whose version is a release
    number rather than a commit (``solmate@6``).
    """
    v = version.strip()
    if _COMMITISH_RE.match(v):
        return v
    return default_ref.strip() or v


def offline() -> bool:
    """True when fetching is disabled by the environment."""
    return os.environ.get("AUDIT_CORE_OFFLINE", "").strip().lower() in {
        "1", "true", "yes", "on",
    }


def cache_root() -> Path:
    """Directory holding fetched upstream checkouts."""
    override = os.environ.get("AUDIT_CORE_FORKBASE_CACHE", "").strip()
    if override:
        return Path(override)
    base = os.environ.get("XDG_CACHE_HOME", "").strip()
    root = Path(base) if base else Path.home() / ".cache"
    return root / "audit-core" / "forkbases"


def _git(*args: str, cwd: Path | None = None, timeout: int = _GIT_TIMEOUT):
    return subprocess.run(
        ["git", *args], cwd=str(cwd) if cwd else None,
        capture_output=True, text=True, timeout=timeout, check=False,
    )


def _resolve_commit(tree: Path) -> str:
    r = _git("rev-parse", "HEAD", cwd=tree)
    return r.stdout.strip() if r.returncode == 0 else ""


def _checkout(tree: Path, ref: str) -> bool:
    """Check *ref* out, fetching it first when the shallow clone lacks it."""
    if not ref:
        return True
    if _git("checkout", "--quiet", ref, cwd=tree).returncode == 0:
        return True
    # A pinned SHA older than the clone depth is the common case; ask for it
    # directly rather than deepening the whole history.
    if _git("fetch", "--quiet", "--depth", "1", "origin", ref,
            cwd=tree, timeout=_CLONE_TIMEOUT).returncode == 0:
        return _git("checkout", "--quiet", ref, cwd=tree).returncode == 0
    return False


@lru_cache(maxsize=32)
def ensure_upstream(
    name: str, version: str, repo_url: str, ref: str = "",
) -> ResolvedUpstream | None:
    """Return a checkout of *repo_url* at *ref*, cloning into the cache if needed.

    Cached per ``name@version`` so a run that matches twenty contracts against one
    base clones once. Returns None — never raises — when fetching is disabled, git
    is unavailable, or the clone/checkout fails; the delta stage then reports the
    base as having no available source, exactly as it does for a missing snapshot.

    *ref* defaults to *version* when that looks like a commit-ish, which is how the
    generated descriptors record the tree their surfaces were taken from.
    """
    if not repo_url or offline() or shutil.which("git") is None:
        return None

    want = ref or version
    dest = cache_root() / f"{name}@{version}"
    try:
        if not (dest / ".git").is_dir():
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.exists():
                shutil.rmtree(dest, ignore_errors=True)
            r = _git("clone", "--quiet", "--depth", str(_CLONE_DEPTH),
                     repo_url, str(dest), timeout=_CLONE_TIMEOUT)
            if r.returncode != 0:
                shutil.rmtree(dest, ignore_errors=True)
                return None
        if not _checkout(dest, want):
            return None
    except (OSError, subprocess.SubprocessError):
        shutil.rmtree(dest, ignore_errors=True)
        return None

    commit = _resolve_commit(dest)
    if not commit:
        return None
    return ResolvedUpstream(tree=dest, commit=commit, ref=want)
