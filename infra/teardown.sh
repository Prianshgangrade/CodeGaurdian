#!/usr/bin/env bash
# Stop the spend. Two modes (pick one):
#   --stop-apps   scale every Container App to zero replicas (reversible: re-run infra/deploy.sh)
#   --delete-rg   delete the WHOLE resource group after you type its name to confirm (irreversible)
#   bash infra/teardown.sh [--dry-run] [--rg NAME] (--stop-apps | --delete-rg)
# --dry-run with no mode prints the plan for both. Nothing is deleted without the typed confirmation.
set -euo pipefail
DRY=""; RG_ARG=""; STOP=""; DEL=""
while [ $# -gt 0 ]; do
  case "$1" in --dry-run) DRY=1 ;; --rg) RG_ARG="${2:?--rg needs a name}"; shift ;; --stop-apps) STOP=1 ;; --delete-rg) DEL=1 ;;
  -h|--help) sed -n '2,7p' "$0"; exit 0 ;; *) echo "unknown option $1" >&2; exit 2 ;; esac; shift
done
source "$(dirname "${BASH_SOURCE[0]}")/_common.sh"
RG="${RG_ARG:-$(getv AZ_RESOURCE_GROUP)}"; RG="${RG:-rg-codeguardian-dev}"
[ -z "$STOP$DEL" ] && { [ -n "$DRY" ] && STOP=1 DEL=1 || { echo "choose --stop-apps or --delete-rg" >&2; exit 2; }; }
if [ -n "$STOP" ]; then
  echo "# stop: scale all apps in $RG to zero"
  while IFS='|' read -r name dir port kind; do
    run az containerapp update --name "$name" --resource-group "$RG" --min-replicas 0 --max-replicas 1 -o none
  done <<< "$SERVICES"
fi
if [ -n "$DEL" ]; then
  echo "# delete: removes EVERYTHING in $RG (models, Cosmos data, reports, Key Vault)"
  if [ -n "$DRY" ]; then
    echo "would ask: type the resource group name '$RG' to confirm"
    echo "+ az group delete --name $RG --yes --no-wait"
  else
    read -r -p "Type the resource group name ($RG) to confirm deletion: " ans
    [ "$ans" = "$RG" ] || { echo "confirmation did not match; nothing deleted" >&2; exit 1; }
    az group delete --name "$RG" --yes --no-wait
  fi
fi
