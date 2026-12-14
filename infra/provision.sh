#!/usr/bin/env bash
# Phase 1: create the Azure foundation. Idempotent (create-or-update); safe to re-run.
#
#   bash infra/provision.sh [--dry-run] [--rg NAME]
#
#   --dry-run  print every az command, run nothing, touch nothing (no .env writes)
#   --rg NAME  resource group (default AZ_RESOURCE_GROUP from .env, else rg-codeguardian-dev)
#
# Names/models come from .env (copy of .env.example). Missing resource names are generated with a random suffix
# and written to .env BEFORE anything is created. Afterwards the non-secret endpoints are written back to .env.
# No keys are fetched or printed: everything is Entra/RBAC. Needs `az login` and Owner/Contributor + User Access Admin.
set -euo pipefail
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'   # Git Bash must not rewrite /subscriptions/... arguments
cd "$(dirname "${BASH_SOURCE[0]}")/.."

DRY=""; RG_ARG=""
while [ $# -gt 0 ]; do
  case "$1" in --dry-run) DRY=1 ;; --rg) RG_ARG="${2:?--rg needs a name}"; shift ;; -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
  *) echo "unknown option $1" >&2; exit 2 ;; esac; shift
done

SRC=.env; [ -f .env ] || SRC=.env.example
getv() { grep -E "^$1=" "$SRC" 2>/dev/null | head -1 | cut -d= -f2- | tr -d '\r' || true; }
setv() { # persist KEY=VALUE into .env (never in dry-run)
  [ -n "$DRY" ] && return 0
  [ -f .env ] || cp .env.example .env
  if grep -qE "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env; else printf '%s=%s\n' "$1" "$2" >> .env; fi
  SRC=.env
}
SUF="$(printf '%05d' $((RANDOM % 100000)))"; [ -n "$DRY" ] && SUF=00000
name() { # KEY default-with-suffix -> value (persisted if generated)
  local v; v="$(getv "$1")"; if [ -z "$v" ]; then v="$2"; setv "$1" "$v"; fi; echo "$v"
}
need() { local v; v="$(getv "$1")"; if [ -z "$v" ]; then if [ -n "$DRY" ]; then echo "<$1>"; else echo "Set $1 in .env first" >&2; exit 1; fi; else echo "$v"; fi; }

RG="${RG_ARG:-$(getv AZ_RESOURCE_GROUP)}"; RG="${RG:-rg-codeguardian-dev}"
LOC="$(getv AZ_LOCATION)"; LOC="${LOC:-centralindia}"
ACR="$(name AZ_ACR_NAME "acrcodeguard$SUF")";   LAW="$(name AZ_LAW_NAME law-codeguardian)"; CAE="$(name AZ_CAE_NAME cae-codeguardian)"
AOAI="$(name AZ_AOAI_NAME "aoai-codeguard-$SUF")"; SRCH="$(name AZ_SEARCH_NAME "srch-codeguard-$SUF")"
COS="$(name AZ_COSMOS_NAME "cosmos-codeguard-$SUF")"; STG="$(name AZ_STORAGE_NAME "stcodeguard$SUF")"
KV="$(name AZ_KEYVAULT_NAME "kv-codeguard-$SUF")"; IDN="$(name AZ_IDENTITY_NAME id-codeguard)"
DB="$(getv COSMOS_DB)"; DB="${DB:-codeguardian}"
CHAT_DEP="$(getv CHAT_DEPLOYMENT)"; CHAT_DEP="${CHAT_DEP:-chat}"; EMB_DEP="$(getv EMBED_DEPLOYMENT)"; EMB_DEP="${EMB_DEP:-embed}"
CHAT_MODEL="$(need CHAT_MODEL)"; CHAT_VER="$(need CHAT_MODEL_VERSION)"; CHAT_SKU="$(getv CHAT_SKU)"; CHAT_SKU="${CHAT_SKU:-Standard}"; CHAT_CAP="$(getv CHAT_CAPACITY)"; CHAT_CAP="${CHAT_CAP:-30}"
EMB_MODEL="$(need EMBED_MODEL)"; EMB_VER="$(need EMBED_MODEL_VERSION)"; EMB_SKU="$(getv EMBED_SKU)"; EMB_SKU="${EMB_SKU:-Standard}"; EMB_CAP="$(getv EMBED_CAPACITY)"; EMB_CAP="${EMB_CAP:-30}"
BUDGET_AMT="$(getv AZ_BUDGET_AMOUNT)"; BUDGET_AMT="${BUDGET_AMT:-50}"; BUDGET_MAIL="$(getv AZ_BUDGET_EMAIL)"
SUBSCRIPTION="$(getv AZ_SUBSCRIPTION)"

run() { if [ -n "$DRY" ]; then echo "+ $*"; else echo "+ $1 $2 $3 ..."; "$@"; fi; }
cap() { # capture stdout of a read-only command; dry-run prints it and returns a placeholder
  local ph="$1"; shift
  if [ -n "$DRY" ]; then echo "+ $* (captured)" >&2; echo "$ph"; else "$@"; fi
}

[ -n "$SUBSCRIPTION" ] && run az account set --subscription "$SUBSCRIPTION"
echo "# resource group $RG in $LOC (suffix $SUF)"

for ns in Microsoft.App Microsoft.OperationalInsights Microsoft.CognitiveServices Microsoft.Search Microsoft.DocumentDB \
          Microsoft.ContainerRegistry Microsoft.KeyVault Microsoft.ManagedIdentity Microsoft.Consumption Microsoft.Storage; do
  run az provider register -n "$ns"
done

run az group create -n "$RG" -l "$LOC" -o none
run az acr create -g "$RG" -n "$ACR" --sku Basic -o none
run az monitor log-analytics workspace create -g "$RG" -n "$LAW" -l "$LOC" -o none
run az containerapp env create -g "$RG" -n "$CAE" -l "$LOC" --logs-destination azure-monitor -o none
ENV_ID="$(cap '<env-id>' az containerapp env show -g "$RG" -n "$CAE" --query id -o tsv)"
LAW_ID="$(cap '<law-id>' az monitor log-analytics workspace show -g "$RG" -n "$LAW" --query id -o tsv)"
run az monitor diagnostic-settings create --name cg-env-to-law --resource "$ENV_ID" --workspace "$LAW_ID" \
    --logs '[{"categoryGroup":"allLogs","enabled":true}]' -o none

run az cognitiveservices account create -g "$RG" -n "$AOAI" --kind OpenAI --sku S0 -l "$LOC" --custom-domain "$AOAI" --yes -o none
run az cognitiveservices account deployment create -g "$RG" -n "$AOAI" --deployment-name "$CHAT_DEP" \
    --model-name "$CHAT_MODEL" --model-version "$CHAT_VER" --model-format OpenAI --sku-name "$CHAT_SKU" --sku-capacity "$CHAT_CAP" -o none
run az cognitiveservices account deployment create -g "$RG" -n "$AOAI" --deployment-name "$EMB_DEP" \
    --model-name "$EMB_MODEL" --model-version "$EMB_VER" --model-format OpenAI --sku-name "$EMB_SKU" --sku-capacity "$EMB_CAP" -o none

run az search service create -g "$RG" -n "$SRCH" --sku basic -l "$LOC" --auth-options aadOrApiKey --aad-auth-failure-mode http401WithBearerChallenge -o none
run az cosmosdb create -g "$RG" -n "$COS" --kind GlobalDocumentDB --locations regionName="$LOC" --disable-local-auth true -o none
run az cosmosdb sql database create -g "$RG" -a "$COS" -n "$DB" -o none
run az storage account create -g "$RG" -n "$STG" -l "$LOC" --sku Standard_LRS --allow-blob-public-access false -o none
run az storage container-rm create --storage-account "$STG" -g "$RG" --name reports -o none
run az storage share-rm create --storage-account "$STG" -g "$RG" --name work -o none
run az keyvault create -g "$RG" -n "$KV" -l "$LOC" --enable-rbac-authorization true -o none
run az identity create -g "$RG" -n "$IDN" -l "$LOC" -o none

# ---- role assignments: identity (apps) and the signed-in user (local dev), scoped per resource
PID="$(cap '<identity-principal-id>' az identity show -g "$RG" -n "$IDN" --query principalId -o tsv)"
ME="$(cap '<signed-in-user-object-id>' az ad signed-in-user show --query id -o tsv)"
sid() { cap "<$1-id>" "${@:2}" --query id -o tsv; }
AOAI_ID="$(sid aoai az cognitiveservices account show -g "$RG" -n "$AOAI")"; SRCH_ID="$(sid search az search service show -g "$RG" -n "$SRCH")"
STG_ID="$(sid storage az storage account show -g "$RG" -n "$STG")";           KV_ID="$(sid keyvault az keyvault show -g "$RG" -n "$KV")"
ACR_ID="$(sid acr az acr show -g "$RG" -n "$ACR")"
grant() { # principal-id type role scope
  run az role assignment create --assignee-object-id "$1" --assignee-principal-type "$2" --role "$3" --scope "$4" -o none
}
for who in "$PID:ServicePrincipal" "$ME:User"; do
  p="${who%%:*}"; t="${who##*:}"
  grant "$p" "$t" "Cognitive Services OpenAI User" "$AOAI_ID"
  grant "$p" "$t" "Search Index Data Contributor" "$SRCH_ID"
  grant "$p" "$t" "Storage Blob Data Contributor" "$STG_ID"
  grant "$p" "$t" "Key Vault Secrets User" "$KV_ID"
done
grant "$PID" ServicePrincipal AcrPull "$ACR_ID"
grant "$ME" User "Search Service Contributor" "$SRCH_ID"     # developer creates indexes locally (RAG ingest)
grant "$ME" User "Key Vault Secrets Officer" "$KV_ID"        # developer stores the secrets
grant "$ME" User "AcrPush" "$ACR_ID"

# Cosmos data-plane role (built-in "Cosmos DB Built-in Data Contributor") - not idempotent, so check first
for p in "$PID" "$ME"; do
  have="$(cap '' az cosmosdb sql role assignment list -g "$RG" -a "$COS" --query "[?principalId=='$p'] | length(@)" -o tsv)"
  if [ "${have:-0}" = "0" ]; then
    run az cosmosdb sql role assignment create -g "$RG" -a "$COS" --role-definition-id 00000000-0000-0000-0000-000000000002 --principal-id "$p" --scope / -o none
  fi
done

# ---- cost control: budget alert on the resource group
SUB_ID="$(cap '<subscription-id>' az account show --query id -o tsv)"
BODY="$(mktemp)"
cat > "$BODY" <<JSON
{"properties":{"category":"Cost","amount":$BUDGET_AMT,"timeGrain":"Monthly",
 "timePeriod":{"startDate":"$(date -u +%Y-%m-01)T00:00:00Z","endDate":"2030-12-31T00:00:00Z"},
 "notifications":{"actual80":{"enabled":true,"operator":"GreaterThan","threshold":80,"contactEmails":["${BUDGET_MAIL:-<AZ_BUDGET_EMAIL>}"]}}}}
JSON
if [ -n "$DRY" ] || [ -n "$BUDGET_MAIL" ]; then
  run az rest --method put --url "https://management.azure.com/subscriptions/$SUB_ID/resourceGroups/$RG/providers/Microsoft.Consumption/budgets/budget-codeguardian?api-version=2023-05-01" --body "@$BODY" -o none
else
  echo "! AZ_BUDGET_EMAIL not set: skipping consumption budget alert (set it in .env and re-run)" >&2
fi
rm -f "$BODY"

# ---- write non-secret endpoints back to .env
if [ -z "$DRY" ]; then
  setv AOAI_ENDPOINT "$(az cognitiveservices account show -g "$RG" -n "$AOAI" --query properties.endpoint -o tsv)"
  setv SEARCH_ENDPOINT "https://$SRCH.search.windows.net"
  setv COSMOS_ENDPOINT "$(az cosmosdb show -g "$RG" -n "$COS" --query documentEndpoint -o tsv)"
  setv BLOB_ACCOUNT_URL "https://$STG.blob.core.windows.net"
  setv KEYVAULT_URL "$(az keyvault show -g "$RG" -n "$KV" --query properties.vaultUri -o tsv)"
  setv AZ_RESOURCE_GROUP "$RG"
  echo "Done. Endpoints written to .env. Next: python harness/verify_azure.py rg registry workspace environment"
else
  echo "# dry-run complete: nothing was executed or written"
fi
