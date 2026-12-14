#!/usr/bin/env bash
# Require the `CodeGuardian AI` check on the default branch of the test repo (GitHub branch protection, via the gh CLI).
#   bash infra/branch_protection.sh [--dry-run] --repo owner/name [--branch main]
# Needs `gh auth login` as a repo admin. PUT replaces the branch's protection settings, so re-running is idempotent.
set -euo pipefail
DRY=""; REPO=""; BRANCH="main"
while [ $# -gt 0 ]; do
  case "$1" in --dry-run) DRY=1 ;; --repo) REPO="${2:?--repo owner/name}"; shift ;; --branch) BRANCH="${2:?--branch needs a name}"; shift ;;
  -h|--help) sed -n '2,5p' "$0"; exit 0 ;; *) echo "unknown option $1" >&2; exit 2 ;; esac; shift
done
[ -z "$REPO" ] && { [ -n "$DRY" ] && REPO="<owner>/<repo>" || { echo "--repo owner/name is required" >&2; exit 2; }; }
BODY='{
  "required_status_checks": {"strict": true, "checks": [{"context": "CodeGuardian AI"}]},
  "enforce_admins": false,
  "required_pull_request_reviews": null,
  "restrictions": null
}'
if [ -n "$DRY" ]; then
  echo "+ gh api --method PUT repos/$REPO/branches/$BRANCH/protection --input -   # required check: CodeGuardian AI"
  echo "$BODY"
else
  echo "$BODY" | gh api --method PUT "repos/$REPO/branches/$BRANCH/protection" --input - >/dev/null
  echo "branch $BRANCH of $REPO now requires the 'CodeGuardian AI' check"
fi
