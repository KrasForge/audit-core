#!/usr/bin/env bash
# File the exploit-chaining improvement issues on KrasForge/audit-core.
#
# REQUIRES a token with "Issues: write". The fine-grained PAT in GITHUB_TOKEN at
# the time of writing has admin/maintain/push/triage but NOT Issues:write, so
# `gh issue create` fails with:
#     GraphQL: Resource not accessible by personal access token (createIssue)
# Fix the token scope, then run this. Re-running skips issues whose title exists.
#
#   ./file-issues.sh            # file them
#   ./file-issues.sh --dry-run  # print what would be filed
set -euo pipefail

REPO="${REPO:-KrasForge/audit-core}"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DRY=0; [[ "${1:-}" == "--dry-run" ]] && DRY=1

declare -a FILES=(
  "02-stage0-guardrails.md"
  "03-stage1-code-grounded-atoms.md"
  "04-stage2-readwrite-direction.md"
  "05-stage3-typed-invariant-preconditions.md"
  "06-stage4-execution-backed.md"
  "07-stage5-asp-typed-atoms.md"
  "08-scorecard-and-lane-roles.md"
)
declare -a TITLES=(
  "p6.7 Stage 0: restrict the chain pool and stop emitting graded chains"
  "p6.7 Stage 1: ground capability atoms in the target's identifiers, not prose"
  "p6.7 Stage 2: derive edge direction from callSequence read/write sets"
  "p6.7 Stage 3: type preconditions over the existing invariant-ID vocabulary"
  "p6.7 Stage 4: decide transitions by executing the composed PoCs"
  "p6.7 Stage 5: feed the ASP lane typed atoms, then fix initial self-overlap"
  "p6.7: chain-quality scorecard and distinct roles for the two lanes"
)
EPIC_TITLE="Exploit chaining decides composition from prose tokens (tracking)"

exists() { gh issue list --repo "$REPO" --state all --search "in:title \"$1\"" --json title \
             --jq '.[].title' 2>/dev/null | grep -Fxq "$1"; }

create() { # title, body-file -> issue number on stdout
  if (( DRY )); then echo "DRY: would create: $1" >&2; echo 0; return; fi
  gh issue create --repo "$REPO" --title "$1" --body-file "$2" \
    | tee /dev/stderr | grep -oE '[0-9]+$' | tail -1
}

# 1. epic
if exists "$EPIC_TITLE"; then
  EPIC=$(gh issue list --repo "$REPO" --state all --search "in:title \"$EPIC_TITLE\"" \
           --json number --jq '.[0].number')
  echo "epic already exists: #$EPIC" >&2
else
  EPIC=$(create "$EPIC_TITLE" "$DIR/01-epic.md")
fi

# 2. sub-issues, with #EPIC resolved
NUMS=()
for i in "${!FILES[@]}"; do
  t="${TITLES[$i]}"
  if exists "$t"; then
    n=$(gh issue list --repo "$REPO" --state all --search "in:title \"$t\"" --json number --jq '.[0].number')
    echo "exists, skipping: #$n $t" >&2
  else
    tmp="$(mktemp)"; sed "s/#EPIC/#${EPIC}/g" "$DIR/${FILES[$i]}" > "$tmp"
    n=$(create "$t" "$tmp"); rm -f "$tmp"
  fi
  NUMS+=("$n")
done

# 3. rewrite the epic's placeholder links with the real numbers
if (( ! DRY )); then
  body="$(mktemp)"; cp "$DIR/01-epic.md" "$body"
  for i in "${!NUMS[@]}"; do sed -i "s/#S${i}\b/#${NUMS[$i]}/g" "$body"; done
  gh issue edit "$EPIC" --repo "$REPO" --body-file "$body" >/dev/null && rm -f "$body"
  echo "epic #$EPIC updated with sub-issue links" >&2
fi
echo "done: epic #$EPIC, subs ${NUMS[*]}" >&2
