#!/usr/bin/env python3
"""Post audit-core diff-review findings as inline PR review comments.

Reads the ``--comments`` JSON emitted by ``audit-core review-diff`` (a list of
``{path, line, body}`` payloads, already redacted and hunk-anchored) and posts
the ones not already present as a single batched PR review via the GitHub REST
API. Dependency-free (stdlib ``urllib``); intended to run inside the
``pr-review`` GitHub Action with ``GITHUB_TOKEN``.

Dedup: a finding is skipped when an existing review comment on the PR sits on
the same ``path`` + ``line`` and carries the same ``[audit-core] <detector>``
marker, so re-pushes do not repost the same finding.

Usage::

    python scripts/pr_review_comment.py comments.json

Environment: ``GITHUB_TOKEN``, ``GITHUB_REPOSITORY`` (owner/repo),
``GITHUB_EVENT_PATH`` (the pull_request event payload). Exit status is 0 even
when nothing is posted; a non-zero status means a hard API/config error.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request

_API = "https://api.github.com"
# The stable marker line every audit-core comment body starts with.
_MARKER = re.compile(r"\[audit-core\]\s+[A-Z]+:\s+(\S+)")


def _comment_key(path: str, line: int, body: str) -> tuple[str, int, str] | None:
    """Identity of a comment for dedup: (path, line, detector) or None."""
    m = _MARKER.search(body or "")
    if not m:
        return None
    return (path, int(line or 0), m.group(1))


def new_comments(
    proposed: list[dict], existing: list[dict],
) -> list[dict]:
    """Return the *proposed* payloads whose (path, line, detector) key is not
    already present among *existing* PR review comments."""
    seen = set()
    for c in existing:
        key = _comment_key(c.get("path", ""), c.get("line") or c.get("original_line") or 0,
                           c.get("body", ""))
        if key:
            seen.add(key)
    out = []
    for c in proposed:
        key = _comment_key(c.get("path", ""), c.get("line", 0), c.get("body", ""))
        if key is None or key in seen:
            continue
        seen.add(key)
        out.append(c)
    return out


def _request(method: str, url: str, token: str, payload: dict | None = None) -> object:
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", f"Bearer {token}")
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", "audit-core-pr-review")
    with urllib.request.urlopen(req) as resp:  # noqa: S310 (trusted API host)
        return json.loads(resp.read() or "null")


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: pr_review_comment.py <comments.json>", file=sys.stderr)
        return 2
    proposed = json.loads(open(argv[1]).read())
    if not proposed:
        print("no findings on changed lines — nothing to post")
        return 0

    token = os.environ.get("GITHUB_TOKEN", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    if not (token and repo and event_path):
        print("GITHUB_TOKEN / GITHUB_REPOSITORY / GITHUB_EVENT_PATH required",
              file=sys.stderr)
        return 1
    event = json.loads(open(event_path).read())
    pr = event.get("pull_request") or {}
    number = pr.get("number")
    head_sha = (pr.get("head") or {}).get("sha", "")
    if not number:
        print("not a pull_request event — skipping", file=sys.stderr)
        return 0

    existing: list[dict] = []
    page = 1
    while True:
        batch = _request(
            "GET", f"{_API}/repos/{repo}/pulls/{number}/comments?per_page=100&page={page}",
            token)
        if not isinstance(batch, list) or not batch:
            break
        existing.extend(batch)
        if len(batch) < 100:
            break
        page += 1

    to_post = new_comments(proposed, existing)
    if not to_post:
        print(f"all {len(proposed)} finding(s) already commented — nothing new")
        return 0

    review = {
        "commit_id": head_sha,
        "event": "COMMENT",
        "body": f"🛡️ audit-core diff review: {len(to_post)} new finding(s) on changed lines.",
        "comments": [
            {"path": c["path"], "line": int(c["line"]), "side": "RIGHT", "body": c["body"]}
            for c in to_post
        ],
    }
    try:
        _request("POST", f"{_API}/repos/{repo}/pulls/{number}/reviews", token, review)
    except urllib.error.HTTPError as exc:  # pragma: no cover - network path
        print(f"failed to post review: {exc.code} {exc.read().decode()[:400]}",
              file=sys.stderr)
        return 1
    print(f"posted {len(to_post)} inline comment(s)")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main(sys.argv))
