#!/usr/bin/env bash
# Build every image in ACR (no local Docker needed) and tag it with the git short sha.
#   bash infra/build_push.sh [--dry-run] [--rg NAME] [--tag TAG] [--only SERVICE]
# Build context is the repo root; each service's Dockerfile lives in its own folder. Re-running is safe: the same tag is rebuilt.
set -euo pipefail
DRY=""; RG_ARG=""; TAG=""; ONLY=""
while [ $# -gt 0 ]; do
  case "$1" in --dry-run) DRY=1 ;; --rg) RG_ARG="${2:?--rg needs a name}"; shift ;; --tag) TAG="${2:?--tag needs a value}"; shift ;;
  --only) ONLY="${2:?--only needs a service}"; shift ;; -h|--help) sed -n '2,5p' "$0"; exit 0 ;; *) echo "unknown option $1" >&2; exit 2 ;; esac; shift
done
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"
RG="${RG_ARG:-$(getv AZ_RESOURCE_GROUP)}"; RG="${RG:-rg-codeguardian-dev}"
ACR="$(need AZ_ACR_NAME)"; TAG="${TAG:-$(short_sha)}"
echo "# registry $ACR  tag $TAG  (resource group $RG)"
while IFS='|' read -r name dir port kind; do
  [ -n "$ONLY" ] && [ "$ONLY" != "$name" ] && continue
  run az acr build --registry "$ACR" --resource-group "$RG" --image "$name:$TAG" --file "$dir/Dockerfile" .
done <<< "$SERVICES"
