#!/usr/bin/env bash
# File the drafts in this directory as GitHub issues on KrasForge/audit-core.
#
# These were written because the configured fine-grained PAT has repo admin but
# NOT Issues:write, so both `gh issue create` and the GitHub MCP
# `create_issue` fail with "Resource not accessible by personal access token".
# Re-run this once a token with Issues:write is in the environment.
#
# Each draft is a markdown file with YAML front matter:
#   ---
#   title: "..."
#   labels: bug
#   ---
#   <body>
#
# Usage:
#   ./file-drafts.sh            # file every NNN-*.md in this directory
#   ./file-drafts.sh 003 007    # file only the drafts whose number prefix matches
#   DRY_RUN=1 ./file-drafts.sh  # print the gh commands without running them

set -euo pipefail

REPO="KrasForge/audit-core"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ $# -gt 0 ]]; then
  files=()
  for n in "$@"; do
    while IFS= read -r f; do files+=("$f"); done < <(ls "$HERE"/"$n"-*.md)
  done
else
  files=("$HERE"/[0-9][0-9][0-9]-*.md)
fi

for f in "${files[@]}"; do
  [[ -e "$f" ]] || continue

  # Front matter is the first --- ... --- block.
  # Strip the surrounding quotes AND unescape any \" inside the title, or the
  # backslashes reach the GitHub title verbatim (bit issues #3550 and #3553).
  title=$(awk 'NR>1 && /^---$/{exit} /^title:/{sub(/^title:[ \t]*/,""); gsub(/^"|"$/,""); gsub(/\\"/,"\""); print}' "$f")
  labels=$(awk 'NR>1 && /^---$/{exit} /^labels:/{sub(/^labels:[ \t]*/,""); print}' "$f")
  body_file=$(mktemp)
  awk 'NR==1 && /^---$/{fm=1; next} fm==1 && /^---$/{fm=2; next} fm==2' "$f" > "$body_file"

  if [[ -z "$title" ]]; then
    echo "skip (no title in front matter): $f" >&2
    rm -f "$body_file"
    continue
  fi

  args=(issue create --repo "$REPO" --title "$title" --body-file "$body_file")
  if [[ -n "$labels" ]]; then
    IFS=',' read -ra ls <<< "$labels"
    for l in "${ls[@]}"; do
      l="${l#"${l%%[![:space:]]*}"}"; l="${l%"${l##*[![:space:]]}"}"
      [[ -n "$l" ]] && args+=(--label "$l")
    done
  fi

  if [[ "${DRY_RUN:-}" == "1" ]]; then
    printf 'gh'; printf ' %q' "${args[@]}"; printf '\n  # body: %s\n' "$body_file"
  else
    echo "==> $(basename "$f")"
    gh "${args[@]}"
    rm -f "$body_file"
  fi
done
