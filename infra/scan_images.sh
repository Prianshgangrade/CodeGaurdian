#!/usr/bin/env bash
# Fail if any image has a CRITICAL OS/package vulnerability (trivy). Not run by the unit tests.
#   bash infra/scan_images.sh [--dry-run] [--local] [--tag TAG]
# Default scans the ACR images from build_push.sh; --local scans images built by docker compose (cg-<service>).
set -euo pipefail
DRY=""; LOCAL=""; TAG=""
while [ $# -gt 0 ]; do
  case "$1" in --dry-run) DRY=1 ;; --local) LOCAL=1 ;; --tag) TAG="${2:?--tag needs a value}"; shift ;; -h|--help) sed -n '2,5p' "$0"; exit 0 ;;
  *) echo "unknown option $1" >&2; exit 2 ;; esac; shift
done
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"
if [ -z "$DRY" ] && ! command -v trivy >/dev/null 2>&1; then echo "trivy is not installed (https://trivy.dev); alternatively use Defender for ACR" >&2; exit 1; fi
TAG="${TAG:-$(short_sha)}"
bad=0
while IFS='|' read -r name dir port kind; do
  if [ -n "$LOCAL" ]; then ref="cg-$name"; else ref="$(need AZ_ACR_NAME).azurecr.io/$name:$TAG"; fi
  run trivy image --severity CRITICAL --exit-code 1 --ignore-unfixed "$ref" || bad=1
done <<< "$SERVICES"
exit $bad
